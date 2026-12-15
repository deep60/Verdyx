//! Analyst feedback: reports of wrong verdicts, the owner's review, and the
//! training examples confirmed reports become. See
//! docs/superpowers/specs/2026-12-15-analyst-feedback-design.md.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// Open reports one account may have at once.
pub const MAX_OPEN_REPORTS: i64 = 20;
/// Characters a reason needs, after trimming.
pub const REASON_CHARS: std::ops::RangeInclusive<usize> = 10..=1000;

/// What the reporter says the verdict should have been.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShouldBe {
    Malicious,
    Safe,
}

impl ShouldBe {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "malicious" => Some(Self::Malicious),
            "safe" => Some(Self::Safe),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Malicious => "malicious",
            Self::Safe => "safe",
        }
    }

    /// The training label: 1 malicious, 0 safe.
    pub fn label(&self) -> u8 {
        match self {
            Self::Malicious => 1,
            Self::Safe => 0,
        }
    }
}

/// A report body: `{"shouldBe": "malicious"|"safe", "reason": "…"}`. The
/// reason is trimmed and must be 10 to 1,000 characters.
pub fn validate_report(body: &Value) -> Result<(ShouldBe, String), &'static str> {
    let should_be = body
        .get("shouldBe")
        .and_then(Value::as_str)
        .and_then(ShouldBe::parse)
        .ok_or("send shouldBe: \"malicious\" or \"safe\"")?;
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or("send a reason")?;
    if !REASON_CHARS.contains(&reason.chars().count()) {
        return Err("the reason must be 10 to 1,000 characters");
    }
    Ok((should_be, reason.to_string()))
}

#[derive(Debug)]
pub enum ReportError {
    /// This account already reported this scan.
    AlreadyReported,
    Db(sqlx::Error),
}

/// Open reports this account has filed.
pub async fn open_report_count(pool: &PgPool, reporter: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM verdict_reports WHERE reporter_id = $1 AND status = 'open'",
    )
    .bind(reporter)
    .fetch_one(pool)
    .await
}

/// Files a report. Returns its id.
pub async fn insert_report(
    pool: &PgPool,
    submission: Uuid,
    reporter: Uuid,
    scan_owner: Uuid,
    team: Option<Uuid>,
    should_be: ShouldBe,
    reason: &str,
) -> Result<Uuid, ReportError> {
    sqlx::query_scalar(
        r#"INSERT INTO verdict_reports
               (submission_id, reporter_id, scan_owner_id, organization_id, should_be, reason)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING id"#,
    )
    .bind(submission)
    .bind(reporter)
    .bind(scan_owner)
    .bind(team)
    .bind(should_be.as_str())
    .bind(reason)
    .fetch_one(pool)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.code().as_deref() == Some("23505") => {
            ReportError::AlreadyReported
        }
        _ => ReportError::Db(e),
    })
}

/// May a confirmed report on a new scan become a training example?
/// Signed-out scans never; team scans by the team's setting; others by the
/// account's. Any doubt (a failed lookup) means no.
pub async fn may_train(pool: &PgPool, submitter: Uuid, team: Option<Uuid>) -> bool {
    if submitter.is_nil() {
        return false;
    }
    let found: Result<Option<bool>, sqlx::Error> = match team {
        Some(t) => {
            sqlx::query_scalar("SELECT train_on_files FROM organizations WHERE id = $1")
                .bind(t)
                .fetch_optional(pool)
                .await
        }
        None => {
            sqlx::query_scalar("SELECT train_on_files FROM users WHERE id = $1")
                .bind(submitter)
                .fetch_optional(pool)
                .await
        }
    };
    match found {
        Ok(v) => v.unwrap_or(false),
        Err(e) => {
            tracing::warn!("could not read the training setting; not training: {e}");
            false
        }
    }
}

// ─── Review ───────────────────────────────────────────────────────────────

/// May this caller confirm or reject reports? The site owner only: an admin
/// session, never a moderator and never a team key.
pub fn is_owner(claims: &crate::middleware::auth::Claims) -> bool {
    claims.org_id.is_none() && (claims.role == "admin" || claims.is_admin)
}

pub const NOTE_OPTED_OUT: &str = "the scan's owner turned off model training";
pub const NOTE_PURGED: &str =
    "file already deleted (after 30 days): confirming records the verdict but can't make a model example";
pub const NOTE_FILE_TYPE: &str = "no model for this file type yet";
pub const NOTE_UNREADABLE: &str =
    "the PE model couldn't read this file, so it can't make an example";
pub const NOTE_TOO_LARGE: &str =
    "file is larger than the PE model reads, so it can't make an example";

/// The analysis engine's answer to `/feedback/pe-features` as an example: a
/// PE vector, a no-example note for answers that won't change on retry
/// (file deleted, not a Windows program, unreadable, too large), or an
/// error that leaves the report open.
pub fn example_from_engine(status: u16, body: &Value) -> Result<Example, String> {
    let reason = body.get("reason").and_then(Value::as_str);
    match (status, reason) {
        (200, _) => Ok(Example {
            kind: "pe",
            value: Some(
                serde_json::json!({"featureset": body["featureset"], "vector": body["vector"]}),
            ),
            note: None,
        }),
        (404, Some("file_deleted")) => Ok(Example::none(NOTE_PURGED)),
        (422, Some("not_pe")) => Ok(Example::none(NOTE_FILE_TYPE)),
        (422, Some("unreadable")) => Ok(Example::none(NOTE_UNREADABLE)),
        (422, Some("too_large")) => Ok(Example::none(NOTE_TOO_LARGE)),
        _ => Err(body
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("the analysis engine answered {status}"))),
    }
}

/// What confirming a report would save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExamplePlan {
    /// The PE model's feature vector, computed from the stored file.
    Pe,
    /// The link, its final address and redirects.
    Url,
    /// No example, and why.
    None(&'static str),
}

/// The opt-out first, then a deleted file, then the scan's type.
pub fn plan_example(submission_type: &str, may_train: bool, file_purged: bool) -> ExamplePlan {
    if !may_train {
        return ExamplePlan::None(NOTE_OPTED_OUT);
    }
    match submission_type {
        "url" => ExamplePlan::Url,
        "file" if file_purged => ExamplePlan::None(NOTE_PURGED),
        "file" => ExamplePlan::Pe,
        _ => ExamplePlan::None(NOTE_FILE_TYPE),
    }
}

/// A link as the URL model sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRoute {
    pub url: String,
    pub final_url: Option<String>,
    pub redirects: Vec<String>,
}

/// Rebuild a link's route from its engines' stored metadata. The URL checks
/// store `redirect_chain` (scans since analyst feedback) and `final_url`;
/// either may sit at the top or under `metadata`. A chain wins; older scans
/// give the final address alone, or just the link.
pub fn link_route(url: &str, reports: &[Value]) -> LinkRoute {
    let places = || {
        reports
            .iter()
            .flat_map(|r| [Some(r), r.get("metadata")])
            .flatten()
    };
    let chain: Option<Vec<String>> = places().find_map(|v| {
        let hops: Vec<String> = v
            .get("redirect_chain")?
            .as_array()?
            .iter()
            .filter_map(|h| h.as_str().map(str::to_string))
            .collect();
        (!hops.is_empty()).then_some(hops)
    });
    // Shaped as the engine hands a link to the URL model (url_model_route):
    // the final address apart, and only the hops that redirected.
    if let Some(mut hops) = chain {
        let final_url = hops.pop();
        return LinkRoute {
            url: url.to_string(),
            final_url,
            redirects: hops,
        };
    }
    LinkRoute {
        url: url.to_string(),
        final_url: places().find_map(|v| v.get("final_url")?.as_str().map(str::to_string)),
        redirects: Vec::new(),
    }
}

/// The email telling a reporter their report was decided: (to, subject,
/// body). `None` when there's no address to send to.
pub fn decision_email(
    should_be: ShouldBe,
    confirmed: bool,
    scan_link: &str,
    to: Option<&str>,
) -> Option<(String, String, String)> {
    let to = to.map(str::trim).filter(|t| !t.is_empty())?;
    let (subject, outcome) = if confirmed {
        (
            "Your report on a Verdyx scan was confirmed",
            format!(
                "You reported that this scan should be {}, and we agree. Thank you: confirmed \
                 reports help Verdyx's models avoid the same mistake.",
                should_be.as_str()
            ),
        )
    } else {
        (
            "Your report on a Verdyx scan was reviewed",
            format!(
                "You reported that this scan should be {}. We looked at it and are keeping the \
                 verdict as it is.",
                should_be.as_str()
            ),
        )
    };
    let body = format!("Hello,\n\n{outcome}\n\nThe scan: {scan_link}\n\nVerdyx\n");
    Some((to.to_string(), subject.to_string(), body))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Confirm,
    Reject,
}

/// What the example builder needs to know about a report's scan.
#[derive(Debug, Clone)]
pub struct ReportFacts {
    pub id: Uuid,
    pub submission_id: Uuid,
    pub url: Option<String>,
    pub should_be: ShouldBe,
    pub reporter_id: Uuid,
}

/// A saved example: kind ("pe", "url" or "none"), its JSON, and a note when
/// none was saved.
#[derive(Debug, Clone, PartialEq)]
pub struct Example {
    pub kind: &'static str,
    pub value: Option<Value>,
    pub note: Option<String>,
}

impl Example {
    pub fn none(note: &str) -> Self {
        Self {
            kind: "none",
            value: None,
            note: Some(note.to_string()),
        }
    }
}

#[derive(Debug)]
pub enum DecideError {
    NotFound,
    NotOpen,
    /// The example couldn't be built; the report stays open.
    Example(String),
    Db(sqlx::Error),
}

impl From<sqlx::Error> for DecideError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

#[derive(Debug, Clone)]
pub struct Decided {
    pub status: &'static str,
    pub example: Option<Example>,
    pub facts: ReportFacts,
}

/// Confirm or reject an open report. On confirm the example is built first
/// (by `build`, for a PE or link plan); if that fails nothing changes. The
/// final update only applies to a report that is still open.
pub async fn decide<F, Fut>(
    pool: &PgPool,
    report_id: Uuid,
    decision: Decision,
    decided_by: Uuid,
    build: F,
) -> Result<Decided, DecideError>
where
    F: FnOnce(ReportFacts, ExamplePlan) -> Fut,
    Fut: std::future::Future<Output = Result<Example, String>>,
{
    type Row = (
        Uuid,
        String,
        String,
        Uuid,
        String,
        bool,
        bool,
        Option<String>,
    );
    let row: Option<Row> = sqlx::query_as(
        r#"SELECT r.submission_id, r.status, r.should_be, r.reporter_id, s.submission_type,
                  COALESCE(s.may_train, FALSE), s.file_purged_at IS NOT NULL, s.url
           FROM verdict_reports r JOIN submissions s ON s.id = r.submission_id
           WHERE r.id = $1"#,
    )
    .bind(report_id)
    .fetch_optional(pool)
    .await?;
    let (submission_id, status, should_be, reporter_id, kind, may_train, purged, url) =
        row.ok_or(DecideError::NotFound)?;
    if status != "open" {
        return Err(DecideError::NotOpen);
    }
    let facts = ReportFacts {
        id: report_id,
        submission_id,
        url,
        should_be: ShouldBe::parse(&should_be).unwrap_or(ShouldBe::Safe),
        reporter_id,
    };
    let example = match decision {
        Decision::Reject => None,
        Decision::Confirm => Some(match plan_example(&kind, may_train, purged) {
            ExamplePlan::None(note) => Example::none(note),
            plan => build(facts.clone(), plan)
                .await
                .map_err(DecideError::Example)?,
        }),
    };
    let new_status = match decision {
        Decision::Confirm => "confirmed",
        Decision::Reject => "rejected",
    };
    let done = sqlx::query(
        r#"UPDATE verdict_reports
           SET status = $2, example_kind = $3, example = $4, example_note = $5,
               decided_at = NOW(), decided_by = $6
           WHERE id = $1 AND status = 'open'"#,
    )
    .bind(report_id)
    .bind(new_status)
    .bind(example.as_ref().map(|e| e.kind))
    .bind(example.as_ref().and_then(|e| e.value.clone()))
    .bind(example.as_ref().and_then(|e| e.note.clone()))
    .bind(decided_by)
    .execute(pool)
    .await?;
    if done.rows_affected() == 0 {
        return Err(DecideError::NotOpen);
    }
    Ok(Decided {
        status: new_status,
        example,
        facts,
    })
}

// ─── Export and deletion ───────────────────────────────────────────────────

/// Account deletion removes the reports the account filed and the reports on
/// scans it made for itself. Reports on its team scans stay with the team
/// (they go when the scan or the team is deleted, by cascade).
pub const DELETE_ACCOUNT_REPORTS_SQL: &str = "DELETE FROM verdict_reports \
     WHERE reporter_id = $1 OR (scan_owner_id = $1 AND organization_id IS NULL)";

/// One line of the training export, without the newline:
/// `{"id","label","confirmed_at":<unix seconds>, ...example}`. `None` when
/// the report's example is of another kind than the export's `model`.
pub fn export_line(
    model: &str,
    kind: &str,
    id: Uuid,
    label: u8,
    confirmed_at: chrono::DateTime<chrono::Utc>,
    example: &Value,
) -> Option<String> {
    if model != kind {
        return None;
    }
    let mut line = serde_json::Map::new();
    line.insert("id".into(), serde_json::json!(id));
    line.insert("label".into(), serde_json::json!(label));
    line.insert(
        "confirmed_at".into(),
        serde_json::json!(confirmed_at.timestamp()),
    );
    for (k, v) in example.as_object()? {
        line.entry(k.clone()).or_insert_with(|| v.clone());
    }
    serde_json::to_string(&Value::Object(line)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::auth::Claims;
    use serde_json::json;

    #[test]
    fn a_report_needs_a_direction_and_a_reason_of_10_to_1000_chars() {
        assert!(validate_report(&json!({"shouldBe": "malicious", "reason": "short"})).is_err());
        assert!(
            validate_report(&json!({"shouldBe": "bad", "reason": "long enough reason"})).is_err()
        );
        assert!(validate_report(&json!({"reason": "long enough reason"})).is_err());
        assert!(validate_report(&json!({"shouldBe": "safe", "reason": "é".repeat(1000)})).is_ok());
        assert!(validate_report(&json!({"shouldBe": "safe", "reason": "x".repeat(1001)})).is_err());
        assert!(validate_report(&json!({"shouldBe": "safe", "reason": 42})).is_err());
        let (s, r) =
            validate_report(&json!({"shouldBe": "safe", "reason": "  our own installer  "}))
                .unwrap();
        assert_eq!((s.as_str(), r.as_str()), ("safe", "our own installer"));
        assert_eq!(
            (ShouldBe::Malicious.label(), ShouldBe::Safe.label()),
            (1, 0)
        );
        assert_eq!(ShouldBe::parse("malicious"), Some(ShouldBe::Malicious));
    }

    #[test]
    fn link_route_prefers_the_stored_chain() {
        let reports = [
            json!({"reason": "Not listed"}),
            json!({"final_url": "http://c/", "redirect_chain": ["http://a/", "http://b/", "http://c/"]}),
        ];
        let r = link_route("http://a/", &reports);
        assert_eq!(r.url, "http://a/");
        assert_eq!(r.final_url.as_deref(), Some("http://c/"));
        // As the model scores a link (url_model_route): the hops that
        // redirected, without the final address.
        assert_eq!(r.redirects, ["http://a/", "http://b/"]);
        // Also found one level down, under "metadata".
        let nested = [json!({"metadata": {"redirect_chain": ["http://a/", "http://d/"]}})];
        assert_eq!(
            link_route("http://a/", &nested).final_url.as_deref(),
            Some("http://d/")
        );
    }

    #[test]
    fn link_route_without_a_chain_uses_the_submitted_url() {
        let r = link_route("http://a/", &[json!({"final_url": "http://x/"})]);
        assert_eq!(r.final_url.as_deref(), Some("http://x/"));
        assert!(r.redirects.is_empty());
        let r = link_route("http://a/", &[]);
        assert_eq!(
            (r.url.as_str(), r.final_url, r.redirects.len()),
            ("http://a/", None, 0)
        );
    }

    #[test]
    fn plan_example_follows_opt_out_then_purge_then_type() {
        assert_eq!(
            plan_example("file", false, false),
            ExamplePlan::None(NOTE_OPTED_OUT)
        );
        assert_eq!(
            plan_example("url", false, false),
            ExamplePlan::None(NOTE_OPTED_OUT)
        );
        assert_eq!(
            plan_example("file", true, true),
            ExamplePlan::None(NOTE_PURGED)
        );
        assert_eq!(plan_example("file", true, false), ExamplePlan::Pe);
        assert_eq!(
            plan_example("email", true, false),
            ExamplePlan::None(NOTE_FILE_TYPE)
        );
        assert_eq!(plan_example("url", true, false), ExamplePlan::Url);
        assert_eq!(
            NOTE_PURGED,
            "file already deleted (after 30 days): confirming records the verdict but can't make a model example"
        );
    }

    fn claims(role: &str, is_admin: bool, team: Option<Uuid>) -> Claims {
        let mut c = Claims::new(Uuid::new_v4(), "a@b.c".into(), role.into(), 1);
        c.is_admin = is_admin;
        c.org_id = team;
        c
    }

    #[test]
    fn only_the_owner_reviews() {
        assert!(is_owner(&claims("admin", false, None)));
        assert!(is_owner(&claims("user", true, None)));
        assert!(!is_owner(&claims("moderator", false, None)));
        assert!(!is_owner(&claims("admin", false, Some(Uuid::new_v4()))));
    }

    #[test]
    fn decision_email_is_none_without_an_address() {
        assert!(
            decision_email(ShouldBe::Safe, true, "https://verdyx.dev/analysis/1", None).is_none()
        );
        assert!(decision_email(
            ShouldBe::Safe,
            true,
            "https://verdyx.dev/analysis/1",
            Some(" ")
        )
        .is_none());
        let (to, subject, body) = decision_email(
            ShouldBe::Safe,
            true,
            "https://verdyx.dev/analysis/1",
            Some("a@b.c"),
        )
        .unwrap();
        assert_eq!(
            (to.as_str(), subject.as_str()),
            ("a@b.c", "Your report on a Verdyx scan was confirmed")
        );
        assert!(body.contains("https://verdyx.dev/analysis/1") && body.contains("safe"));
        let (_, subject, _) =
            decision_email(ShouldBe::Malicious, false, "x", Some("a@b.c")).unwrap();
        assert_eq!(subject, "Your report on a Verdyx scan was reviewed");
    }

    #[test]
    fn export_line_flattens_the_example() {
        let id = Uuid::new_v4();
        let at = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let pe = json!({"featureset": "1:ab", "vector": [0.5, null]});
        let line = export_line("pe", "pe", id, 1, at, &pe).unwrap();
        assert!(!line.contains('\n'));
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["label"], 1);
        assert_eq!(v["confirmed_at"], 1_800_000_000i64);
        assert_eq!(v["featureset"], "1:ab");
        assert_eq!(v["vector"], json!([0.5, null]));
        assert_eq!(v["id"], serde_json::json!(id));
        let url = json!({"url": "http://a/", "final_url": null, "redirects": []});
        assert!(export_line("pe", "url", id, 0, at, &url).is_none());
        assert!(export_line("url", "url", id, 0, at, &url).is_some());
    }

    #[tokio::test]
    async fn deleting_an_account_or_team_or_scan_removes_its_reports() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            eprintln!("skipping: API_GATEWAY_DATABASE_URL not set");
            return;
        };
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let user = |db: sqlx::PgPool| async move {
            let id = Uuid::new_v4();
            let name = format!("del-{}", &id.to_string()[..8]);
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, created_at, updated_at) \
                 VALUES ($1, $2, $3, 'x', NOW(), NOW())",
            )
            .bind(id)
            .bind(&name)
            .bind(format!("{name}@example.com"))
            .execute(&db)
            .await
            .unwrap();
            id
        };
        let scan = |db: sqlx::PgPool, owner: Uuid, team: Option<Uuid>| async move {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO submissions (id, submitter_id, organization_id, submission_type, analysis_status, file_hash) \
                 VALUES ($1, $2, $3, 'file', 'completed', $4)",
            )
            .bind(id)
            .bind(owner)
            .bind(team)
            .bind(id.to_string())
            .execute(&db)
            .await
            .unwrap();
            id
        };
        let exists = |db: sqlx::PgPool, id: Uuid| async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM verdict_reports WHERE id = $1)",
            )
            .bind(id)
            .fetch_one(&db)
            .await
            .unwrap()
        };
        let owner = user(db.clone()).await;
        let reporter = user(db.clone()).await;
        let team = Uuid::new_v4();
        sqlx::query("INSERT INTO organizations (id, name, created_by) VALUES ($1, $2, $3)")
            .bind(team)
            .bind(format!("t-{}", &team.to_string()[..8]))
            .bind(owner)
            .execute(&db)
            .await
            .unwrap();
        let reason = "a reason long enough";

        // A scan deleted (retention deletes the submission row).
        let s1 = scan(db.clone(), owner, None).await;
        let r1 = insert_report(&db, s1, reporter, owner, None, ShouldBe::Safe, reason)
            .await
            .unwrap();
        sqlx::query("DELETE FROM submissions WHERE id = $1")
            .bind(s1)
            .execute(&db)
            .await
            .unwrap();
        assert!(!exists(db.clone(), r1).await);

        // A team deleted.
        let s2 = scan(db.clone(), owner, Some(team)).await;
        let r2 = insert_report(&db, s2, reporter, owner, Some(team), ShouldBe::Safe, reason)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(team)
            .execute(&db)
            .await
            .unwrap();
        assert!(!exists(db.clone(), r2).await);

        // The scan owner's account deleted: reports on their personal scans go.
        let s3 = scan(db.clone(), owner, None).await;
        let r3 = insert_report(&db, s3, reporter, owner, None, ShouldBe::Safe, reason)
            .await
            .unwrap();
        sqlx::query(DELETE_ACCOUNT_REPORTS_SQL)
            .bind(owner)
            .execute(&db)
            .await
            .unwrap();
        assert!(!exists(db.clone(), r3).await);

        // The reporter's account deleted: what they filed goes.
        let r4 = insert_report(&db, s3, owner, owner, None, ShouldBe::Malicious, reason)
            .await
            .unwrap();
        let r5 = insert_report(&db, s3, reporter, owner, None, ShouldBe::Safe, reason)
            .await
            .unwrap();
        sqlx::query(DELETE_ACCOUNT_REPORTS_SQL)
            .bind(reporter)
            .execute(&db)
            .await
            .unwrap();
        assert!(!exists(db.clone(), r5).await);
        assert!(exists(db.clone(), r4).await);

        for q in [
            "DELETE FROM submissions WHERE submitter_id = $1",
            "DELETE FROM users WHERE id = $1",
        ] {
            for u in [owner, reporter] {
                sqlx::query(q).bind(u).execute(&db).await.unwrap();
            }
        }
    }

    #[test]
    fn engine_answers_become_an_example_a_note_or_an_error() {
        let ok = example_from_engine(
            200,
            &json!({"featureset": "1:ab", "dim": 2, "vector": [1.0, null]}),
        )
        .unwrap();
        assert_eq!(ok.kind, "pe");
        assert_eq!(ok.value.unwrap()["vector"], json!([1.0, null]));
        let note = |status, reason: &str| {
            example_from_engine(status, &json!({"error": "x", "reason": reason}))
                .unwrap()
                .note
                .unwrap()
        };
        assert_eq!(note(404, "file_deleted"), NOTE_PURGED);
        assert_eq!(note(422, "not_pe"), NOTE_FILE_TYPE);
        assert_eq!(note(422, "unreadable"), NOTE_UNREADABLE);
        assert_eq!(note(422, "too_large"), NOTE_TOO_LARGE);
        // Anything else leaves the report open, with the engine's reason.
        assert_eq!(
            example_from_engine(503, &json!({"error": "PE model service not configured"}))
                .unwrap_err(),
            "PE model service not configured"
        );
        assert_eq!(
            example_from_engine(404, &json!({"error": "scan not found"})).unwrap_err(),
            "scan not found"
        );
        assert_eq!(
            example_from_engine(502, &Value::Null).unwrap_err(),
            "the analysis engine answered 502"
        );
    }

    #[tokio::test]
    async fn confirm_keeps_the_report_open_when_features_fail() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            eprintln!("skipping: API_GATEWAY_DATABASE_URL not set");
            return;
        };
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let carol = Uuid::new_v4();
        let name = format!("dec-{}", &carol.to_string()[..8]);
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, created_at, updated_at) \
             VALUES ($1, $2, $3, 'x', NOW(), NOW())",
        )
        .bind(carol)
        .bind(&name)
        .bind(format!("{name}@example.com"))
        .execute(&db)
        .await
        .unwrap();
        let scan = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO submissions (id, submitter_id, submission_type, analysis_status, file_hash, file_path, may_train) \
             VALUES ($1, $2, 'file', 'completed', $3, 'uploads/x', TRUE)",
        )
        .bind(scan)
        .bind(carol)
        .bind(&name)
        .execute(&db)
        .await
        .unwrap();
        let report = insert_report(
            &db,
            scan,
            carol,
            carol,
            None,
            ShouldBe::Safe,
            "a reason long enough",
        )
        .await
        .unwrap();

        let failed = decide(&db, report, Decision::Confirm, carol, |_, _| async {
            Err("ML service unreachable".to_string())
        })
        .await;
        assert!(matches!(failed, Err(DecideError::Example(_))));
        let (status, decided): (String, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as("SELECT status, decided_at FROM verdict_reports WHERE id = $1")
                .bind(report)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!((status.as_str(), decided), ("open", None));

        let done = decide(&db, report, Decision::Reject, carol, |_, _| async {
            Err("not called".to_string())
        })
        .await
        .unwrap();
        assert_eq!(done.status, "rejected");
        assert!(matches!(
            decide(&db, report, Decision::Confirm, carol, |_, _| async {
                Err(String::new())
            })
            .await,
            Err(DecideError::NotOpen)
        ));

        sqlx::query("DELETE FROM submissions WHERE id = $1")
            .bind(scan)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(carol)
            .execute(&db)
            .await
            .unwrap();
    }

    /// Against a real database; runs only when API_GATEWAY_DATABASE_URL is
    /// set, and removes what it adds.
    #[tokio::test]
    async fn reports_are_limited_and_unique() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            eprintln!("skipping: API_GATEWAY_DATABASE_URL not set");
            return;
        };
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let bob = Uuid::new_v4();
        let name = format!("rep-{}", &bob.to_string()[..8]);
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, created_at, updated_at) \
             VALUES ($1, $2, $3, 'x', NOW(), NOW())",
        )
        .bind(bob)
        .bind(&name)
        .bind(format!("{name}@example.com"))
        .execute(&db)
        .await
        .unwrap();
        let mut scans = Vec::new();
        for i in 0..MAX_OPEN_REPORTS {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO submissions (id, submitter_id, submission_type, analysis_status, file_hash) \
                 VALUES ($1, $2, 'file', 'completed', $3)",
            )
            .bind(id)
            .bind(bob)
            .bind(format!("{name}-{i}"))
            .execute(&db)
            .await
            .unwrap();
            insert_report(
                &db,
                id,
                bob,
                bob,
                None,
                ShouldBe::Safe,
                "a reason long enough",
            )
            .await
            .unwrap();
            scans.push(id);
        }
        assert_eq!(open_report_count(&db, bob).await.unwrap(), MAX_OPEN_REPORTS);
        let again = insert_report(
            &db,
            scans[0],
            bob,
            bob,
            None,
            ShouldBe::Safe,
            "a reason long enough",
        )
        .await;
        assert!(matches!(again, Err(ReportError::AlreadyReported)));

        sqlx::query("DELETE FROM submissions WHERE submitter_id = $1")
            .bind(bob)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(open_report_count(&db, bob).await.unwrap(), 0);
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(bob)
            .execute(&db)
            .await
            .unwrap();
    }
}
