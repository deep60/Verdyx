//! Data for the Android security audit: tracker SDKs and credential formats.

use std::collections::BTreeSet;
use std::hash::{DefaultHasher, Hash, Hasher};

use lazy_static::lazy_static;
use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::Serialize;

use super::apk_audit::Severity;

/// Most credentials listed for one app.
pub const MAX_CREDENTIALS: usize = 20;

/// Credential formats precise enough to report, with their severity. Google
/// API keys are expected in Android apps (Firebase, Maps) and restricted by
/// Google, so they are only noted.
const CREDENTIALS: &[(&str, &str, Severity)] = &[
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b", Severity::High),
    ("stripe_live", r"\bsk_live_[0-9a-zA-Z]{24,}", Severity::High),
    (
        "private_key",
        // The header must be followed by key material: code that parses PEM
        // holds the header alone.
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s*[A-Za-z0-9+/]{64}",
        Severity::High,
    ),
    ("slack", r"\bxox[baprs]-[0-9A-Za-z-]{10,}", Severity::High),
    ("github", r"\bgh[pousr]_[0-9A-Za-z]{36}\b", Severity::High),
    (
        "sendgrid",
        r"\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}",
        Severity::High,
    ),
    (
        "telegram_bot",
        r"\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}",
        Severity::Medium,
    ),
    (
        "discord_webhook",
        r"discord(?:app)?\.com/api/webhooks/[0-9]+/[0-9A-Za-z_-]{60,}",
        Severity::Medium,
    ),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}", Severity::Info),
];

/// Analytics, advertising, attribution and crash-reporting SDKs, found by
/// their Java package in the app's DEX code: (name, category, descriptor
/// prefix).
pub const TRACKERS: &[(&str, &str, &str)] = &[
    (
        "Google Firebase Analytics",
        "analytics",
        "Lcom/google/firebase/analytics/",
    ),
    (
        "Google Analytics",
        "analytics",
        "Lcom/google/android/gms/analytics/",
    ),
    (
        "Facebook Analytics",
        "analytics",
        "Lcom/facebook/appevents/",
    ),
    ("Amplitude", "analytics", "Lcom/amplitude/"),
    ("Mixpanel", "analytics", "Lcom/mixpanel/"),
    ("Segment", "analytics", "Lcom/segment/analytics/"),
    ("Flurry", "analytics", "Lcom/flurry/"),
    ("Yandex AppMetrica", "analytics", "Lcom/yandex/metrica/"),
    ("AppMetrica", "analytics", "Lio/appmetrica/"),
    ("Heap", "analytics", "Lio/heap/"),
    ("CleverTap", "analytics", "Lcom/clevertap/"),
    ("MoEngage", "analytics", "Lcom/moengage/"),
    ("Braze", "analytics", "Lcom/braze/"),
    ("Appboy (Braze)", "analytics", "Lcom/appboy/"),
    ("OneSignal", "analytics", "Lcom/onesignal/"),
    ("Countly", "analytics", "Lly/count/"),
    ("Matomo", "analytics", "Lorg/matomo/"),
    ("Smartlook", "analytics", "Lcom/smartlook/"),
    ("UXCam", "analytics", "Lcom/uxcam/"),
    ("Microsoft Clarity", "analytics", "Lcom/microsoft/clarity/"),
    ("New Relic", "analytics", "Lcom/newrelic/agent/"),
    (
        "Microsoft App Center",
        "analytics",
        "Lcom/microsoft/appcenter/",
    ),
    (
        "Google AdMob",
        "advertising",
        "Lcom/google/android/gms/ads/",
    ),
    (
        "Facebook Audience Network",
        "advertising",
        "Lcom/facebook/ads/",
    ),
    ("AppLovin", "advertising", "Lcom/applovin/"),
    ("Unity Ads", "advertising", "Lcom/unity3d/ads/"),
    ("ironSource", "advertising", "Lcom/ironsource/"),
    ("Vungle", "advertising", "Lcom/vungle/"),
    ("Chartboost", "advertising", "Lcom/chartboost/"),
    ("InMobi", "advertising", "Lcom/inmobi/"),
    ("Mintegral", "advertising", "Lcom/mbridge/"),
    ("Pangle", "advertising", "Lcom/bytedance/sdk/openadsdk/"),
    ("Amazon Ads", "advertising", "Lcom/amazon/device/ads/"),
    ("AppsFlyer", "attribution", "Lcom/appsflyer/"),
    ("Adjust", "attribution", "Lcom/adjust/sdk/"),
    ("Branch", "attribution", "Lio/branch/"),
    ("Kochava", "attribution", "Lcom/kochava/"),
    ("Singular", "attribution", "Lcom/singular/sdk/"),
    ("Tenjin", "attribution", "Lcom/tenjin/"),
    (
        "Firebase Crashlytics",
        "crash reporting",
        "Lcom/google/firebase/crashlytics/",
    ),
    ("Crashlytics", "crash reporting", "Lcom/crashlytics/"),
    ("Sentry", "crash reporting", "Lio/sentry/"),
    ("Bugsnag", "crash reporting", "Lcom/bugsnag/"),
    ("Instabug", "crash reporting", "Lcom/instabug/"),
];

fn bytes_regex(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .expect("audit pattern compiles")
}

lazy_static! {
    static ref CREDENTIAL_SET: RegexSet = RegexSetBuilder::new(CREDENTIALS.iter().map(|c| c.1))
        .unicode(false)
        .build()
        .expect("credential patterns compile");
    static ref CREDENTIAL_RES: Vec<Regex> = CREDENTIALS.iter().map(|c| bytes_regex(c.1)).collect();
    static ref TRACKER_SET: RegexSet =
        RegexSetBuilder::new(TRACKERS.iter().map(|t| regex::escape(t.2)))
            .unicode(false)
            .build()
            .expect("tracker prefixes compile");
}

/// A credential found in the app. Only a masked preview is kept, never the
/// value: reports can be shared by link.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialHit {
    pub kind: &'static str,
    /// The first four characters and an ellipsis.
    pub preview: String,
    pub length: usize,
    /// The file it was found in, e.g. `classes.dex`.
    pub location: String,
    /// Tells two keys apart without keeping either.
    #[serde(skip)]
    fingerprint: u64,
}

/// Add every credential in `bytes` to `out`, once per distinct value and at
/// most `MAX_CREDENTIALS` in all.
pub fn find_credentials(bytes: &[u8], location: &str, out: &mut Vec<CredentialHit>) {
    for i in CREDENTIAL_SET.matches(bytes).into_iter() {
        let kind = CREDENTIALS[i].0;
        for m in CREDENTIAL_RES[i].find_iter(bytes) {
            if out.len() >= MAX_CREDENTIALS {
                return;
            }
            let value = m.as_bytes();
            let mut h = DefaultHasher::new();
            value.hash(&mut h);
            let fingerprint = h.finish();
            if out.iter().any(|o| o.fingerprint == fingerprint) {
                continue;
            }
            let preview = if kind == "private_key" {
                "PEM block".to_string()
            } else {
                format!("{}…", String::from_utf8_lossy(&value[..4.min(value.len())]))
            };
            out.push(CredentialHit {
                kind,
                preview,
                length: value.len(),
                location: location.to_string(),
                fingerprint,
            });
        }
    }
}

pub fn credential_severity(kind: &str) -> Severity {
    CREDENTIALS
        .iter()
        .find(|c| c.0 == kind)
        .map_or(Severity::Medium, |c| c.2)
}

/// Add the trackers whose package appears in `dex` to `found`.
pub fn find_trackers(dex: &[u8], found: &mut BTreeSet<&'static str>) {
    for i in TRACKER_SET.matches(dex).into_iter() {
        found.insert(TRACKERS[i].0);
    }
}

pub fn tracker_category(name: &str) -> Option<&'static str> {
    TRACKERS
        .iter()
        .chain(IOS_TRACKERS)
        .find(|t| t.0 == name)
        .map(|t| t.1)
}

/// iOS tracker SDKs: name, category and marker. A marker starting `fw:` is a
/// framework folder name; any other is a class-name prefix of at least 8
/// characters, searched for in the executable.
/// Names match the Android table where the SDK is the same, so one tracker
/// has one category.
pub const IOS_TRACKERS: &[(&str, &str, &str)] = &[
    (
        "Google Firebase Analytics",
        "analytics",
        "fw:FirebaseAnalytics",
    ),
    ("Google Firebase Analytics", "analytics", "FIRAnalytics"),
    (
        "Firebase Crashlytics",
        "crash reporting",
        "fw:FirebaseCrashlytics",
    ),
    ("Firebase Crashlytics", "crash reporting", "FIRCrashlytics"),
    ("Google AdMob", "advertising", "fw:GoogleMobileAds"),
    ("Google AdMob", "advertising", "GADMobileAds"),
    ("Facebook Analytics", "analytics", "fw:FBSDKCoreKit"),
    ("Facebook Analytics", "analytics", "FBSDKAppEvents"),
    (
        "Facebook Audience Network",
        "advertising",
        "fw:FBAudienceNetwork",
    ),
    ("Facebook Audience Network", "advertising", "FBAdSettings"),
    ("AppsFlyer", "attribution", "fw:AppsFlyerLib"),
    ("AppsFlyer", "attribution", "AppsFlyerLib"),
    ("Adjust", "attribution", "fw:AdjustSdk"),
    ("Adjust", "attribution", "ADJConfig"),
    ("Branch", "attribution", "fw:Branch"),
    ("Branch", "attribution", "BranchUniversalObject"),
    ("Amplitude", "analytics", "fw:Amplitude"),
    ("Amplitude", "analytics", "fw:AmplitudeSwift"),
    ("Mixpanel", "analytics", "fw:Mixpanel"),
    ("Mixpanel", "analytics", "MixpanelInstance"),
    ("Segment", "analytics", "fw:Segment"),
    ("Segment", "analytics", "SEGAnalyticsConfiguration"),
    ("Sentry", "crash reporting", "fw:Sentry"),
    ("Sentry", "crash reporting", "SentrySDK"),
    ("Bugsnag", "crash reporting", "fw:Bugsnag"),
    ("Bugsnag", "crash reporting", "BugsnagConfiguration"),
    ("AppLovin", "advertising", "fw:AppLovinSDK"),
    ("AppLovin", "advertising", "ALSdkSettings"),
    ("Unity Ads", "advertising", "fw:UnityAds"),
    ("Unity Ads", "advertising", "UnityAdsInitializationDelegate"),
    ("OneSignal", "analytics", "fw:OneSignal"),
    ("OneSignal", "analytics", "fw:OneSignalFramework"),
    ("Braze", "analytics", "fw:BrazeKit"),
    ("Braze", "analytics", "fw:Appboy_iOS_SDK"),
    ("Flurry", "analytics", "fw:Flurry_iOS_SDK"),
    ("Flurry", "analytics", "FlurrySessionBuilder"),
    ("Microsoft Clarity", "analytics", "fw:Clarity"),
    ("Instabug", "crash reporting", "fw:Instabug"),
];

lazy_static! {
    /// Class-name markers of `IOS_TRACKERS`, and the row each came from.
    static ref IOS_CLASS_ROWS: Vec<usize> = IOS_TRACKERS
        .iter()
        .enumerate()
        .filter(|(_, t)| !t.2.starts_with("fw:"))
        .map(|(i, _)| i)
        .collect();
    static ref IOS_CLASS_SET: RegexSet =
        RegexSetBuilder::new(IOS_CLASS_ROWS.iter().map(|&i| regex::escape(IOS_TRACKERS[i].2)))
            .unicode(false)
            .build()
            .expect("iOS tracker markers compile");
}

/// Add the iOS trackers found by framework folder name or by class name in
/// the executable to `found`.
pub fn find_ios_trackers(
    frameworks: &[String],
    executable: &[u8],
    found: &mut BTreeSet<&'static str>,
) {
    for t in IOS_TRACKERS {
        if let Some(fw) = t.2.strip_prefix("fw:") {
            if frameworks.iter().any(|f| f == fw) {
                found.insert(t.0);
            }
        }
    }
    for i in IOS_CLASS_SET.matches(executable).into_iter() {
        found.insert(IOS_TRACKERS[IOS_CLASS_ROWS[i]].0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key-shaped string built at run time, so no literal key sits in the
    /// source for scanners to flag.
    fn fake(prefix: &str, body: char, len: usize) -> String {
        format!("{prefix}{}", body.to_string().repeat(len))
    }

    #[test]
    fn known_formats_are_found_and_masked() {
        let stripe = fake(&["sk", "live", ""].join("_"), 'a', 24);
        let aws = fake("AKIA", 'Q', 16);
        let data = format!("\0{stripe}\0x\0{aws}\0");
        let mut hits = Vec::new();
        find_credentials(data.as_bytes(), "classes.dex", &mut hits);
        let kinds: Vec<_> = hits.iter().map(|h| h.kind).collect();
        assert_eq!(kinds, vec!["aws_access_key", "stripe_live"]);
        assert_eq!(hits[1].preview, "sk_l…");
        assert_eq!(hits[1].length, stripe.len());
        assert_eq!(hits[1].location, "classes.dex");
        let json = serde_json::to_string(&hits).unwrap();
        assert!(!json.contains(&stripe) && !json.contains(&aws), "{json}");
    }

    #[test]
    fn public_key_pem_is_not_a_private_key() {
        let mut hits = Vec::new();
        let public = ["-----BEGIN ", "PUBLIC KEY-----\nMIIB"].concat();
        find_credentials(public.as_bytes(), "assets/k.pem", &mut hits);
        assert!(hits.is_empty());
        // The header alone is what PEM-parsing code holds, not a key.
        let header = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        find_credentials(header.as_bytes(), "classes.dex", &mut hits);
        assert!(hits.is_empty());
        let private = ["-----BEGIN RSA ", "PRIVATE KEY-----\nMIIE", &"Q".repeat(70)].concat();
        find_credentials(private.as_bytes(), "assets/k.pem", &mut hits);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            (hits[0].kind, hits[0].preview.as_str()),
            ("private_key", "PEM block")
        );
    }

    #[test]
    fn the_same_key_is_listed_once_and_hits_are_capped() {
        let key = fake("AIza", 'b', 35);
        let mut hits = Vec::new();
        find_credentials(
            format!("{key} {key}").as_bytes(),
            "resources.arsc",
            &mut hits,
        );
        find_credentials(key.as_bytes(), "classes2.dex", &mut hits);
        assert_eq!(hits.len(), 1);

        let many: String = (0..40)
            .map(|i| format!(" AKIA{:016} ", i))
            .collect::<Vec<_>>()
            .join("");
        find_credentials(many.as_bytes(), "classes.dex", &mut hits);
        assert_eq!(hits.len(), MAX_CREDENTIALS);
    }

    #[test]
    fn severity_of_each_kind() {
        assert_eq!(credential_severity("google_api_key"), Severity::Info);
        assert_eq!(credential_severity("aws_access_key"), Severity::High);
        assert_eq!(credential_severity("telegram_bot"), Severity::Medium);
    }

    #[test]
    fn tracker_found_by_descriptor() {
        let dex = b"\0Lcom/appsflyer/AppsFlyerLib;\0Lio/sentry/Sentry;\0Lcom/example/Main;\0";
        let mut found = std::collections::BTreeSet::new();
        find_trackers(dex, &mut found);
        assert_eq!(
            found.into_iter().collect::<Vec<_>>(),
            vec!["AppsFlyer", "Sentry"]
        );
        assert_eq!(tracker_category("Sentry"), Some("crash reporting"));
        assert!(TRACKERS.len() >= 40);
    }
}
