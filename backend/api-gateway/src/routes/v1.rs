use axum::{
    middleware,
    routing::{delete, get, patch, post, put},
    Router,
};

use crate::{
    handlers::{
        analysis, auth, bounty, chain, consensus_proxy, engines, health, oauth, organization,
        reputation, submission, user, web_intel, web_recon, webhook,
    },
    middleware::{auth as auth_mw, rate_limiter},
    AppState,
};

/// Create all routes for API v1
pub fn create_routes(state: AppState) -> Router {
    // ── Public routes (no auth) ──────────────────────────
    let public_routes = Router::new()
        .nest("/health", health_routes())
        .nest("/auth", auth_routes(state.clone()))
        .route("/status", get(crate::handlers::status::public_status))
        .route(
            "/billing/config",
            get(crate::handlers::billing::public_config),
        )
        .route("/billing/webhook", post(crate::handlers::billing::webhook))
        .route("/mailbox/inbound", post(crate::handlers::mailbox::inbound))
        .route("/chain", get(chain::get_chain))
        .route("/chain/bounties", get(chain::get_chain_bounties));

    // ── Mixed routes (optional auth) ─────────────────────
    let mixed_routes = Router::new()
        .nest("/bounties", bounty_routes())
        .nest("/analysis", analysis_routes(state.clone()))
        .nest("/engines", engine_routes())
        .nest("/reputation", reputation_routes())
        .nest("/submissions", submission_routes(state.clone()))
        .route(
            "/voting/bounty/{bounty_id}/phase",
            get(consensus_proxy::get_phase),
        )
        .route(
            "/voting/bounty/{bounty_id}/commit",
            post(consensus_proxy::commit_vote),
        )
        .route(
            "/voting/bounty/{bounty_id}/reveal",
            post(consensus_proxy::reveal_vote),
        )
        .route("/disputes/create", post(consensus_proxy::create_dispute))
        .route(
            "/disputes/bounty/{bounty_id}",
            get(consensus_proxy::get_bounty_disputes),
        )
        .route("/grades/{bounty_id}", get(consensus_proxy::get_grade))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_mw::optional_auth_middleware,
        ));

    // ── Protected routes (strict auth) ───────────────────
    let protected_routes = Router::new()
        .nest("/users", user_routes())
        .nest("/webhooks", webhook_routes())
        .nest("/orgs", team_routes())
        .nest("/invitations", invitation_routes())
        .nest("/retrohunts", retrohunt_routes())
        .nest("/livehunts", livehunt_routes())
        .nest("/findings", finding_routes())
        .nest("/assets", asset_routes())
        .nest("/alerts", alert_routes())
        .nest("/integrations", integration_routes())
        .nest("/reports", report_routes())
        .nest("/admin", admin_routes())
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_mw::auth_middleware,
        ));

    // Merge all route groups and attach state
    Router::new()
        .merge(public_routes)
        .merge(mixed_routes)
        .merge(protected_routes)
        .with_state(state)
}

// ─── Public route groups ────────────────────────────────────────

fn health_routes() -> Router<AppState> {
    Router::new()
        .route("/", get(health::health_check))
        .route("/ready", get(health::readiness_check))
        .route("/live", get(health::liveness_check))
        .route("/metrics", get(health::metrics))
}

fn auth_routes(state: AppState) -> Router<AppState> {
    // Endpoints an attacker can hammer without an account.
    let rate_limited = Router::new()
        .route("/register", post(auth::register))
        .route("/login", post(auth::login))
        .route("/forgot-password", post(auth::forgot_password))
        .route("/reset-password", post(auth::reset_password))
        .route("/oauth/{provider}", get(oauth::start))
        .route("/sso/start", get(crate::handlers::sso::start))
        .route("/sso/check", get(crate::handlers::sso::check))
        .route_layer(middleware::from_fn_with_state(
            state,
            rate_limiter::auth_rate_limit_middleware,
        ));

    Router::new()
        .merge(rate_limited)
        .route("/logout", post(auth::logout))
        .route("/refresh", post(auth::refresh_token))
        .route("/verify", get(auth::verify_token))
        .route("/profile", get(auth::get_profile))
        .route("/verify-email", post(auth::verify_email))
        .route("/api-key", post(auth::generate_api_key))
        .route("/wallet/connect", post(auth::collect_wallet))
        .route("/wallet/disconnect", post(auth::disconnect_wallet))
        .route("/oauth/providers", get(oauth::providers))
        .route("/oauth/{provider}/callback", get(oauth::callback))
        .route("/sso/callback", get(crate::handlers::sso::callback))
}

// ─── Mixed route groups (optional auth) ─────────────────────────

fn bounty_routes() -> Router<AppState> {
    Router::new()
        .route("/", get(bounty::list_bounties))
        .route("/{bounty_id}", get(bounty::get_bounty))
        .route("/{bounty_id}/stats", get(bounty::get_bounty_stats))
        .route("/active", get(bounty::list_active_bounties))
        .route("/completed", get(bounty::list_completed_bounties))
}

fn analysis_routes(state: AppState) -> Router<AppState> {
    let scans = Router::new()
        .route("/submit", post(analysis::submit_analysis))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limiter::scan_rate_limit_middleware,
        ));
    let site_checks = Router::new()
        .route("/web-intel", get(web_intel::inspect_url_web_intel))
        .route("/web-recon", get(web_recon::inspect_url_web_recon))
        .route_layer(middleware::from_fn_with_state(
            state,
            rate_limiter::site_check_rate_limit_middleware,
        ));

    Router::new()
        .merge(scans)
        .merge(site_checks)
        .route("/", get(analysis::list_analyses))
        .route("/stats", get(analysis::get_analysis_stats))
        .route("/activity", get(crate::handlers::activity::get_activity))
        .route("/{analysis_id}", get(analysis::get_analysis))
        .route(
            "/{analysis_id}/details",
            get(analysis::get_analysis_details),
        )
        .route(
            "/by-bounty/{bounty_id}",
            get(analysis::get_analyses_by_bounty),
        )
        .route("/by-hash/{file_hash}", get(analysis::get_analyses_by_hash))
        .route("/{analysis_id}/dispute", post(analysis::dispute_analysis))
}

fn reputation_routes() -> Router<AppState> {
    Router::new()
        .route("/leaderboard", get(reputation::get_leaderboard))
        .route("/leaderboard/top", get(reputation::get_top_analysts))
        .route("/standings", get(reputation::get_standings))
        .route("/user/{user_id}", get(reputation::get_user_reputation))
        .route("/badges", get(reputation::list_available_badges))
        .route(
            "/history/{user_id}",
            get(reputation::get_reputation_history),
        )
        .route("/claim-badge", post(reputation::claim_badge))
}

// ─── Protected route groups (strict auth) ───────────────────────

fn user_routes() -> Router<AppState> {
    Router::new()
        .route("/me", get(user::get_current_user))
        .route("/me", put(user::update_profile))
        .route("/me", delete(user::delete_account))
        .route("/me/stats", get(user::get_user_stats))
        .route("/{user_id}", get(user::get_user_by_id))
        .route("/{user_id}/stats", get(user::get_user_stats_by_id))
        .route("/me/audit", get(crate::handlers::audit::my_audit))
        .route(
            "/me/retention",
            get(crate::handlers::data::get_my_retention)
                .put(crate::handlers::data::set_my_retention),
        )
        .route("/me/export", get(crate::handlers::data::export_my_data))
        .route(
            "/me/privacy",
            get(crate::handlers::privacy::get_my_privacy)
                .put(crate::handlers::privacy::set_my_privacy),
        )
        .route("/me/usage", get(crate::handlers::plans::my_usage))
        .route("/me/api-keys", get(user::list_api_keys))
        .route("/me/api-keys/{key_id}", delete(user::revoke_api_key))
        .route("/me/two-factor", get(crate::handlers::two_factor::status))
        .route(
            "/me/two-factor/setup",
            post(crate::handlers::two_factor::setup),
        )
        .route(
            "/me/two-factor/enable",
            post(crate::handlers::two_factor::enable),
        )
        .route(
            "/me/two-factor/disable",
            post(crate::handlers::two_factor::disable),
        )
        .route(
            "/me/two-factor/recovery-codes",
            post(crate::handlers::two_factor::recovery_codes),
        )
}

fn submission_routes(state: AppState) -> Router<AppState> {
    // Each of these starts an analysis.
    let scans = Router::new()
        .route("/", post(submission::create_submission))
        .route("/file", post(submission::create_file_submission))
        .route("/email", post(submission::create_email_submission))
        .route(
            "/{submission_id}/start-analysis",
            post(submission::start_analysis),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limiter::scan_rate_limit_middleware,
        ));
    let site_checks = Router::new()
        .route(
            "/{submission_id}/web-intel",
            get(web_intel::get_submission_web_intel),
        )
        .route_layer(middleware::from_fn_with_state(
            state,
            rate_limiter::site_check_rate_limit_middleware,
        ));

    Router::new()
        .merge(scans)
        .merge(site_checks)
        .route("/", get(submission::list_submissions))
        .route(
            "/{submission_id}",
            get(submission::get_submission).delete(crate::handlers::data::delete_scan),
        )
        .route(
            "/{submission_id}/vote",
            post(submission::vote_on_submission),
        )
        .route(
            "/{submission_id}/verify",
            post(submission::verify_submission),
        )
        .route(
            "/{submission_id}/stix",
            get(crate::handlers::threat_feed::submission_bundle),
        )
        .route(
            "/{submission_id}/analyses",
            get(submission::get_submission_analyses),
        )
        .route(
            "/{submission_id}/consensus",
            get(submission::get_submission_consensus),
        )
        .route(
            "/{submission_id}/similar",
            get(crate::handlers::similarity::get_similar),
        )
        .route(
            "/{submission_id}/sharing",
            put(crate::handlers::privacy::set_scan_sharing),
        )
        .route(
            "/{submission_id}/report",
            get(crate::handlers::feedback::my_report).post(crate::handlers::feedback::report_scan),
        )
        .route("/my-submissions", get(submission::get_my_submissions))
}

fn team_routes() -> Router<AppState> {
    use organization as o;
    Router::new()
        .route("/", get(o::list_teams).post(o::create_team))
        .route(
            "/{org_id}",
            get(o::get_team)
                .patch(o::rename_team)
                .delete(o::delete_team),
        )
        .route(
            "/{org_id}/members/{user_id}",
            patch(o::set_member_role).delete(o::remove_member),
        )
        .route("/{org_id}/invitations", post(o::invite))
        .route(
            "/{org_id}/invitations/{invitation_id}",
            delete(o::revoke_invitation),
        )
        .route(
            "/{org_id}/api-keys",
            get(o::list_team_keys).post(o::create_team_key),
        )
        .route("/{org_id}/api-keys/{key_id}", delete(o::revoke_team_key))
        .route("/{org_id}/audit", get(crate::handlers::audit::team_audit))
        .route("/{org_id}/deletion", get(o::deletion_preview))
        .route(
            "/{org_id}/two-factor",
            axum::routing::put(crate::handlers::team_two_factor::set),
        )
        .route(
            "/{org_id}/export",
            get(crate::handlers::team_export::export_team),
        )
        .route(
            "/{org_id}/retention",
            put(crate::handlers::data::set_team_retention),
        )
        .route(
            "/{org_id}/privacy",
            put(crate::handlers::privacy::set_team_privacy),
        )
        .route(
            "/{org_id}/sso",
            get(crate::handlers::sso::get_settings).put(crate::handlers::sso::put_settings),
        )
        .route(
            "/{org_id}/sso/domains",
            post(crate::handlers::sso::add_domain),
        )
        .route(
            "/{org_id}/sso/domains/{domain}",
            delete(crate::handlers::sso::remove_domain),
        )
        .route(
            "/{org_id}/sso/domains/{domain}/verify",
            post(crate::handlers::sso::verify_domain),
        )
        .route(
            "/{org_id}/sso/scim-token",
            post(crate::handlers::sso::new_scim_token)
                .delete(crate::handlers::sso::revoke_scim_token),
        )
        .route("/{org_id}/usage", get(crate::handlers::plans::team_usage))
        .route(
            "/{org_id}/billing",
            get(crate::handlers::billing::team_billing),
        )
        .route(
            "/{org_id}/billing/checkout",
            post(crate::handlers::billing::checkout),
        )
        .route(
            "/{org_id}/billing/portal",
            post(crate::handlers::billing::portal),
        )
        .route(
            "/{org_id}/storage",
            get(crate::handlers::storage::list).post(crate::handlers::storage::create),
        )
        .route(
            "/{org_id}/storage/{connection_id}",
            patch(crate::handlers::storage::update).delete(crate::handlers::storage::remove),
        )
        .route(
            "/{org_id}/storage/{connection_id}/scan",
            post(crate::handlers::storage::scan_now),
        )
        .route(
            "/{org_id}/storage/{connection_id}/objects",
            get(crate::handlers::storage::objects),
        )
        .route(
            "/{org_id}/mailbox",
            get(crate::handlers::mailbox::get_mailbox).put(crate::handlers::mailbox::put_mailbox),
        )
        .route(
            "/{org_id}/mailbox/rotate",
            post(crate::handlers::mailbox::rotate),
        )
}

fn admin_routes() -> Router<AppState> {
    use crate::handlers::plans as p;
    use crate::handlers::status as s;
    Router::new()
        .route(
            "/status/incidents",
            get(s::admin_list).post(s::admin_create),
        )
        .route("/status/incidents/{id}/updates", post(s::admin_update))
        .route("/teams", get(p::admin_list_teams))
        .route(
            "/teams/{org_id}/plan",
            get(p::admin_get_plan).put(p::admin_set_plan),
        )
        .route(
            "/verdict-reports",
            get(crate::handlers::feedback::admin_list),
        )
        .route(
            "/verdict-reports/export",
            get(crate::handlers::feedback::admin_export),
        )
        .route(
            "/verdict-reports/{id}/evidence",
            get(crate::handlers::feedback::admin_evidence),
        )
        .route(
            "/verdict-reports/{id}/decision",
            post(crate::handlers::feedback::admin_decide),
        )
        .route(
            "/users/two-factor-reset",
            post(crate::handlers::two_factor::admin_reset),
        )
}

fn retrohunt_routes() -> Router<AppState> {
    use crate::handlers::retrohunt as r;
    Router::new()
        .route("/", get(r::list).post(r::start))
        .route("/{id}", get(r::get).delete(r::cancel_or_remove))
}

fn livehunt_routes() -> Router<AppState> {
    use crate::handlers::livehunt as l;
    Router::new()
        .route("/", get(l::list).post(l::create))
        .route("/{id}", get(l::get).patch(l::update).delete(l::remove))
        .route("/{id}/seen", post(l::mark_seen))
}

fn finding_routes() -> Router<AppState> {
    use crate::handlers::findings as f;
    Router::new()
        .route("/", get(f::list))
        .route("/scan", post(f::scan))
        .route("/scans", get(crate::handlers::scan_runs::list))
        .route("/scans/{id}", get(crate::handlers::scan_runs::get))
        .route("/{id}", get(f::get).patch(f::update))
        .route("/{id}/retest", post(f::retest))
}

fn alert_routes() -> Router<AppState> {
    use crate::handlers::alerts as al;
    Router::new()
        .route("/", get(al::list))
        .route("/read-all", post(al::read_all))
        .route("/rules", get(al::get_rules).put(al::put_rules))
        .route("/email", get(al::get_email).put(al::put_email))
        .route("/{id}/read", post(al::mark_read))
}

fn integration_routes() -> Router<AppState> {
    use crate::handlers::github as gh;
    Router::new().route("/github", get(gh::get).put(gh::put).delete(gh::delete))
}

fn report_routes() -> Router<AppState> {
    use crate::handlers::reports as r;
    Router::new()
        .route("/domains", get(r::domains))
        .route("/domains/{domain}", get(r::domain_report))
}

fn asset_routes() -> Router<AppState> {
    use crate::handlers::assets as a;
    Router::new()
        .route("/", get(a::list).post(a::create))
        .route("/map", get(crate::handlers::relationships::map))
        .route(
            "/dependents",
            get(crate::handlers::relationships::dependents),
        )
        .route("/{id}", delete(a::remove))
        .route("/{id}/verify", post(a::verify))
        .route("/{id}/monitor", put(a::set_monitor))
}

fn invitation_routes() -> Router<AppState> {
    use organization as o;
    Router::new()
        .route("/", get(o::my_invitations))
        .route("/accept", post(o::accept_invitation))
        .route("/{invitation_id}", delete(o::decline_invitation))
}

fn engine_routes() -> Router<AppState> {
    Router::new()
        .route("/", get(engines::list_engines))
        .route("/", post(engines::register_engine))
        .route("/{engine_id}", get(engines::get_engine))
}

fn webhook_routes() -> Router<AppState> {
    Router::new()
        .route("/", get(webhook::list_webhooks))
        .route("/", post(webhook::create_webhook))
        .route("/{webhook_id}", get(webhook::get_webhook))
        .route("/{webhook_id}", put(webhook::update_webhook))
        .route("/{webhook_id}", delete(webhook::delete_webhook))
        .route("/{webhook_id}/test", post(webhook::test_webhook))
        .route(
            "/{webhook_id}/deliveries",
            get(webhook::get_webhook_deliveries),
        )
        .route("/events", get(webhook::list_available_events))
}
