use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use signetlib::claims::LEGACY_BLOB_VERSION;
use signetlib::{codec, IssuerKey};
use sqlx::SqlitePool;
use stripe_edge::SessionInfo;

use crate::catalog::Catalog;
use crate::config::AppConfig;
use crate::db::{self, StoredLicense};
use crate::fulfill::{self, FulfillOutcome, Payment};
use crate::outbox;
use crate::state::AppState;

const RELEASE_USAGE: &str = "usage: signet-shop release <session_id>";
const DISMISS_USAGE: &str = "usage: signet-shop dismiss <id>";
const RECONCILE_USAGE: &str = "usage: signet-shop reconcile --since YYYY-MM-DD";
const ALLOWLIST_USAGE: &str = "usage: signet-shop allowlist <category>";

/// `signet-shop holds [--all]`. Reads the database only; no Stripe connection.
pub async fn holds(flag: Option<&str>) -> Result<()> {
    let all = match flag {
        None => false,
        Some("--all") => true,
        Some(other) => bail!("unknown argument {other}; usage: signet-shop holds [--all]"),
    };
    let cfg = AppConfig::from_env()?;
    let pool = db::connect(&cfg.database_url).await?;
    print!(
        "{}",
        holds_report(&pool, all, Utc::now().timestamp()).await?
    );
    Ok(())
}

async fn holds_report(pool: &SqlitePool, all: bool, now: i64) -> Result<String> {
    let mut out = String::new();
    let holds = db::list_holds(pool, all).await?;
    let title = if all { "Holds" } else { "Open holds" };
    writeln!(out, "{title}: {}", holds.len())?;
    for h in &holds {
        let state = if h.resolved_at.is_some() {
            "resolved"
        } else {
            "open"
        };
        writeln!(
            out,
            "  {:>5}  {state:<8}  {}  {}",
            age(now - h.created_at),
            h.session_id,
            h.reason
        )?;
    }
    writeln!(out, "Dead mail: {}", db::dead_mail_count(pool).await?)?;
    let revoked = db::list_revoked(pool).await?;
    writeln!(out, "Revoked licences: {}", revoked.len())?;
    for lic in &revoked {
        writeln!(
            out,
            "  {}  {}  {}",
            lic.revoked_at.map_or_else(|| "-".into(), utc),
            lic.stripe_session_id,
            lic.revoked_reason.as_deref().unwrap_or("-")
        )?;
    }
    Ok(out)
}

fn age(secs: i64) -> String {
    match secs.max(0) {
        s if s < 60 => format!("{s}s"),
        s if s < 3_600 => format!("{}m", s / 60),
        s if s < 86_400 => format!("{}h", s / 3_600),
        s => format!("{}d", s / 86_400),
    }
}

fn utc(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0).map_or_else(
        || ts.to_string(),
        |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
    )
}

/// `signet-shop release <session_id>`.
pub async fn release(session_id: Option<&str>) -> Result<()> {
    let id = session_id.ok_or_else(|| anyhow!(RELEASE_USAGE))?;
    if !id.starts_with("cs_") {
        bail!("{id} is not a Checkout Session id; close its hold with `signet-shop dismiss {id}`");
    }
    let state = AppState::build(AppConfig::from_env()?).await?;
    releasable(&state, id).await?;
    let session = (state.lookups.session)(&state, id)
        .await
        .context("retrieve the session from Stripe")?
        .ok_or_else(|| anyhow!("Stripe has no session {id}"))?;
    let rec = release_paid(&state, &session).await?;
    println!(
        "Released {id}: licence {} ({}) for {}, {} mail(s) queued",
        rec.license_id,
        rec.sku,
        rec.customer,
        outbox::rows_for(&state, &rec).len()
    );
    Ok(())
}

/// `signet-shop dismiss <id>`. Reads the database only; no Stripe connection.
pub async fn dismiss(id: Option<&str>) -> Result<()> {
    let id = id.ok_or_else(|| anyhow!(DISMISS_USAGE))?;
    let pool = db::connect(&AppConfig::from_env()?.database_url).await?;
    println!("{}", dismiss_hold(&pool, id).await?);
    Ok(())
}

/// Resolves any open hold without minting.
async fn dismiss_hold(pool: &SqlitePool, id: &str) -> Result<String> {
    if !db::resolve_hold(pool, id).await? {
        bail!("no open hold for {id}");
    }
    Ok(if id.starts_with("charge:") {
        format!(
            "hold {id} closed: it recorded a refund or dispute that could not be matched to a \
             sale; check the charge in Stripe and revoke any licence by hand"
        )
    } else {
        format!("hold {id} closed without a licence")
    })
}

/// Errors unless the session has an open hold that records no refund or dispute.
async fn releasable(state: &AppState, session_id: &str) -> Result<()> {
    let hold = db::open_hold(&state.db, session_id)
        .await?
        .ok_or_else(|| anyhow!("no open hold for {session_id}"))?;
    if db::is_reversed(&hold.reason) {
        bail!(
            "hold for {session_id} records {}: the payment was refunded or disputed, not releasing",
            hold.reason
        );
    }
    Ok(())
}

/// Mints the licence for a held, paid session without the economics check,
/// resolving the hold and queueing its mail in one transaction.
pub(crate) async fn release_paid(state: &AppState, session: &SessionInfo) -> Result<StoredLicense> {
    releasable(state, &session.id).await?;
    if !session.paid {
        bail!("session {} is not paid", session.id);
    }
    match fulfill::check_payment(state, session).await? {
        Payment::Clear => {}
        Payment::Reversed(reason) => {
            db::mark_hold_reversed(&state.db, &session.id, &reason).await?;
            bail!(
                "the payment for {} records {reason}: refunded or disputed, not releasing",
                session.id
            );
        }
        Payment::Unknown => bail!(
            "could not read the charge for {} from Stripe; see the log",
            session.id
        ),
    }
    let rec = fulfill::prepare(state, session, true)
        .map_err(|reason| anyhow!("cannot issue a licence for {}: {reason}", session.id))?;
    let mail = outbox::rows_for(state, &rec);
    if !db::release_hold(&state.db, &rec, &mail).await? {
        bail!(
            "the hold for {} changed; run `signet-shop holds`",
            session.id
        );
    }
    Ok(rec)
}

/// `signet-shop reconcile --since YYYY-MM-DD`.
pub async fn reconcile(flag: Option<&str>, date: Option<&str>) -> Result<()> {
    let (Some("--since"), Some(date)) = (flag, date) else {
        bail!(RECONCILE_USAGE);
    };
    let since = NaiveDate::parse_from_str(date, "%Y-%m-%d")
        .with_context(|| format!("invalid date {date}; {RECONCILE_USAGE}"))?
        .and_time(NaiveTime::MIN)
        .and_utc()
        .timestamp();
    let state = AppState::build(AppConfig::from_env()?).await?;
    let sessions = state
        .stripe
        .paid_sessions_since(since)
        .await
        .context("list paid Checkout Sessions")?;
    let t = reconcile_sessions(&state, &sessions).await;
    println!(
        "Paid sessions since {date}: {}\n  fulfilled:       {}\n  already present: {}\n  \
         held:            {}\n  errors:          {}",
        sessions.len(),
        t.fulfilled,
        t.present,
        t.held,
        t.errors
    );
    if t.errors > 0 {
        bail!("{} session(s) failed; see the log", t.errors);
    }
    Ok(())
}

/// `signet-shop reissue`. Loads the catalog and web keys; no Stripe connection.
pub async fn reissue() -> Result<()> {
    let cfg = AppConfig::from_env()?;
    let catalog = crate::catalog::load(&crate::catalog::default_path())?;
    let signing = crate::state::load_signing_keys(&cfg, &catalog)?;
    let legacy = load_legacy_web_keys(&cfg, &catalog)?;
    let pool = db::connect(&cfg.database_url).await?;
    let done = reissue_v1(&pool, &signing, &legacy).await?;
    println!("Re-signed {} v1 licence(s) as v2", done.resigned);
    if done.skipped > 0 {
        println!(
            "Skipped {}: their category is not in the catalog",
            done.skipped
        );
    }
    for failure in &done.failed {
        println!("Not re-signed: {failure}");
    }
    if !done.failed.is_empty() {
        bail!("{} v1 licence(s) not re-signed", done.failed.len());
    }
    Ok(())
}

/// The v1 web public key (`<KEYS_DIR>/<category>/web-public.bin`) of every
/// catalog category that has one.
fn load_legacy_web_keys(cfg: &AppConfig, catalog: &Catalog) -> Result<HashMap<String, [u8; 32]>> {
    let mut map = HashMap::new();
    for category in catalog.category_ids() {
        let path = cfg.keys_dir.join(category).join("web-public.bin");
        if path.exists() {
            map.insert(category.to_string(), codec::read_legacy_key(&path)?);
        }
    }
    Ok(map)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reissued {
    pub resigned: usize,
    /// Rows whose category has no web key.
    pub skipped: usize,
    /// One line per row left as it was: session, licence id and reason.
    pub failed: Vec<String>,
}

/// Re-signs every unrevoked v1 licence with its category's web key once its
/// Ed25519 signature verifies against the category's v1 web key, keeping the
/// v1 blob in `legacy_blob`.
pub(crate) async fn reissue_v1(
    pool: &SqlitePool,
    signing: &HashMap<String, IssuerKey>,
    legacy: &HashMap<String, [u8; 32]>,
) -> Result<Reissued> {
    let mut done = Reissued::default();
    for row in db::live_blobs(pool, None).await? {
        if codec::blob_version(&row.blob).ok() != Some(LEGACY_BLOB_VERSION) {
            continue;
        }
        let Some(key) = signing.get(&row.product) else {
            done.skipped += 1;
            continue;
        };
        let fail = |reason: String| {
            format!(
                "session {}, licence {}: {reason}",
                row.stripe_session_id, row.license_id
            )
        };
        let Some(legacy_key) = legacy.get(&row.product) else {
            done.failed.push(fail(format!(
                "no v1 web key {}/web-public.bin to check it against",
                row.product
            )));
            continue;
        };
        let blob = match codec::reissue_v1(&row.blob, legacy_key, key) {
            Ok(blob) => blob,
            Err(e) => {
                done.failed
                    .push(fail(format!("{:#}", anyhow::Error::from(e))));
                continue;
            }
        };
        if db::replace_blob(pool, &row.stripe_session_id, &row.blob, &blob).await? {
            done.resigned += 1;
        } else {
            done.failed
                .push(fail("changed or revoked during the run".into()));
        }
    }
    Ok(done)
}

/// `signet-shop allowlist <category>`. Reads the database only; no Stripe connection.
pub async fn allowlist(category: Option<&str>) -> Result<()> {
    let category = category.ok_or_else(|| anyhow!(ALLOWLIST_USAGE))?;
    let pool = db::connect(&AppConfig::from_env()?.database_url).await?;
    print!("{}", allowlist_report(&pool, category).await?);
    Ok(())
}

/// The v1 allowlist lines for a category's unrevoked licences, re-signed or not.
async fn allowlist_report(pool: &SqlitePool, category: &str) -> Result<String> {
    let mut out = String::new();
    for row in db::live_blobs(pool, Some(category)).await? {
        let v1 = row.legacy_blob.as_deref().unwrap_or(&row.blob);
        if let Ok(hash) = codec::v1_blob_hash(v1) {
            writeln!(out, "{}", codec::allowlist_line(&hash, &row.license_id))?;
        }
    }
    Ok(out)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    fulfilled: usize,
    present: usize,
    held: usize,
    errors: usize,
}

const RECONCILE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
const RECONCILE_RETRY: Duration = Duration::from_secs(60 * 60);
/// By creation: a session can be paid a day later, and one daily run can fail.
const RECONCILE_LOOKBACK: chrono::Duration = chrono::Duration::days(3);

/// Fulfils recent paid sessions no webhook delivered: at startup, then daily, or an hour after a
/// run with errors. A sale whose hold was dismissed is left alone.
pub async fn reconcile_loop(state: AppState) {
    loop {
        let since = (Utc::now() - RECONCILE_LOOKBACK).timestamp();
        let listed = async {
            let sessions = state.stripe.paid_sessions_since(since).await?;
            without_resolved_holds(&state.db, sessions).await
        };
        let ok = match listed.await {
            Ok(sessions) => {
                let t = reconcile_sessions(&state, &sessions).await;
                tracing::info!(
                    fulfilled = t.fulfilled,
                    present = t.present,
                    held = t.held,
                    errors = t.errors,
                    "reconciled paid sessions"
                );
                t.errors == 0
            }
            Err(e) => {
                tracing::error!("reconcile: listing paid sessions failed: {e:#}");
                false
            }
        };
        tokio::time::sleep(if ok { RECONCILE_EVERY } else { RECONCILE_RETRY }).await;
    }
}

/// Drops the sessions whose hold was dismissed or released.
async fn without_resolved_holds(
    pool: &SqlitePool,
    mut sessions: Vec<SessionInfo>,
) -> Result<Vec<SessionInfo>> {
    let holds = db::list_holds(pool, true).await?;
    sessions.retain(|s| {
        !holds
            .iter()
            .any(|h| h.resolved_at.is_some() && h.session_id == s.id)
    });
    Ok(sessions)
}

/// Runs each paid session through the webhook's fulfil path.
async fn reconcile_sessions(state: &AppState, sessions: &[SessionInfo]) -> Tally {
    let mut t = Tally::default();
    for s in sessions {
        match fulfill::fulfill_paid_session(state, s).await {
            Ok(FulfillOutcome::Ready { inserted: true, .. }) => t.fulfilled += 1,
            Ok(FulfillOutcome::Ready {
                inserted: false, ..
            }) => t.present += 1,
            Ok(FulfillOutcome::Held) => t.held += 1,
            Ok(FulfillOutcome::Pending) => {
                tracing::error!("reconcile: paid session not fulfilled");
                t.errors += 1;
            }
            Err(e) => {
                tracing::error!("reconcile: fulfil failed: {e:#}");
                t.errors += 1;
            }
        }
    }
    t
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::fulfill::tests::{paid_session, stubbed_state, test_state};

    const SKU: &str = "acme-business-annual";

    #[tokio::test]
    async fn reconcile_counts_each_outcome() {
        let state = test_state().await;
        let done = paid_session("cs_done", SKU);
        fulfill::fulfill_paid_session(&state, &done).await.unwrap();
        let mut under = paid_session("cs_under", SKU);
        under.amount_total = Some(1);
        let mut ours = paid_session("cs_ours", SKU);
        ours.metadata.insert("service".into(), "signet".into());
        let sessions = [paid_session("cs_new", SKU), done, under, ours];

        let first = reconcile_sessions(&state, &sessions).await;
        assert_eq!(
            first,
            Tally {
                fulfilled: 2,
                present: 1,
                held: 1,
                errors: 0
            }
        );

        let again = reconcile_sessions(&state, &sessions).await;
        assert_eq!(
            again,
            Tally {
                present: 3,
                held: 1,
                ..Tally::default()
            }
        );

        state.db.close().await;
        let failed = reconcile_sessions(&state, &sessions[..2]).await;
        assert_eq!(
            failed,
            Tally {
                errors: 2,
                ..Tally::default()
            }
        );
    }

    #[tokio::test]
    async fn the_daily_run_skips_a_dismissed_sale() {
        let state = test_state().await;
        for id in ["cs_dismissed", "cs_held"] {
            db::insert_hold(&state.db, id, "no_signing_key", None)
                .await
                .unwrap();
        }
        dismiss_hold(&state.db, "cs_dismissed").await.unwrap();
        let sessions = ["cs_dismissed", "cs_held", "cs_new"].map(|id| paid_session(id, SKU));
        let kept = without_resolved_holds(&state.db, sessions.into())
            .await
            .unwrap();
        let ids: Vec<_> = kept.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["cs_held", "cs_new"]);
    }

    #[tokio::test]
    async fn release_requires_an_open_hold_and_a_paid_session() {
        let state = test_state().await;
        let s = paid_session("cs_nohold", SKU);
        let err = release_paid(&state, &s).await.unwrap_err();
        assert_eq!(err.to_string(), "no open hold for cs_nohold");

        let mut s = paid_session("cs_unpaid", SKU);
        s.metadata.clear();
        fulfill::fulfill_paid_session(&state, &s).await.unwrap();
        s.paid = false;
        let err = release_paid(&state, &s).await.unwrap_err();
        assert_eq!(err.to_string(), "session cs_unpaid is not paid");

        s.paid = true;
        let err = release_paid(&state, &s).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "cannot issue a licence for cs_unpaid: missing_sku"
        );
        assert!(db::open_hold(&state.db, "cs_unpaid")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn release_refuses_a_refunded_payment() {
        let state = stubbed_state().await;
        let mut s = paid_session("cs_release_refunded", SKU);
        s.amount_total = Some(1);
        fulfill::fulfill_paid_session(&state, &s).await.unwrap();
        s.payment_intent_id = Some("pi_refunded".into());
        let err = release_paid(&state, &s).await.unwrap_err();
        assert!(err.to_string().contains("refund:ch_refunded"), "{err:#}");
        let hold = db::open_hold(&state.db, &s.id).await.unwrap().unwrap();
        assert_eq!(hold.reason, "refund:ch_refunded");
        assert!(db::get_by_session(&state.db, &s.id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn release_refuses_an_unreadable_charge_and_keeps_the_hold() {
        let state = stubbed_state().await;
        let mut s = paid_session("cs_release_permanent", SKU);
        s.amount_total = Some(1);
        fulfill::fulfill_paid_session(&state, &s).await.unwrap();
        let before = db::open_hold(&state.db, &s.id).await.unwrap().unwrap();
        s.payment_intent_id = Some("pi_permanent".into());
        let err = release_paid(&state, &s).await.unwrap_err();
        assert!(
            err.to_string().contains("could not read the charge"),
            "{err:#}"
        );
        let after = db::open_hold(&state.db, &s.id).await.unwrap().unwrap();
        assert_eq!(after.reason, before.reason);
        assert!(after.resolved_at.is_none());
        assert!(db::get_by_session(&state.db, &s.id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn reconcile_holds_a_refunded_session() {
        let state = stubbed_state().await;
        let mut s = paid_session("cs_reconcile_refunded", SKU);
        s.payment_intent_id = Some("pi_refunded".into());
        assert_eq!(
            reconcile_sessions(&state, &[s.clone()]).await,
            Tally {
                held: 1,
                ..Tally::default()
            }
        );
        let hold = db::open_hold(&state.db, &s.id).await.unwrap().unwrap();
        assert_eq!(hold.reason, "refund:ch_refunded");
    }

    #[tokio::test]
    async fn charge_hold_is_dismissed_without_a_licence() {
        let state = test_state().await;
        db::insert_hold(&state.db, "charge:ch_x", "lookup_failed:permanent", None)
            .await
            .unwrap();
        let msg = dismiss_hold(&state.db, "charge:ch_x").await.unwrap();
        assert!(msg.starts_with("hold charge:ch_x closed:"), "{msg}");
        assert!(db::open_hold(&state.db, "charge:ch_x")
            .await
            .unwrap()
            .is_none());
        let err = dismiss_hold(&state.db, "charge:ch_x").await.unwrap_err();
        assert_eq!(err.to_string(), "no open hold for charge:ch_x");
    }

    #[tokio::test]
    async fn session_hold_is_dismissed_and_a_new_failure_reopens_it() {
        let state = test_state().await;
        let mut s = paid_session("cs_dismiss", SKU);
        s.amount_total = Some(1);
        fulfill::fulfill_paid_session(&state, &s).await.unwrap();
        let msg = dismiss_hold(&state.db, "cs_dismiss").await.unwrap();
        assert_eq!(msg, "hold cs_dismiss closed without a licence");
        assert!(db::get_by_session(&state.db, "cs_dismiss")
            .await
            .unwrap()
            .is_none());

        assert!(matches!(
            fulfill::fulfill_paid_session(&state, &s).await.unwrap(),
            FulfillOutcome::Held
        ));
        assert!(db::open_hold(&state.db, "cs_dismiss")
            .await
            .unwrap()
            .is_none());
        assert_eq!(db::list_holds(&state.db, true).await.unwrap().len(), 1);

        s.amount_total = Some(2);
        fulfill::fulfill_paid_session(&state, &s).await.unwrap();
        let hold = db::open_hold(&state.db, "cs_dismiss")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hold.reason, "mismatch:amount 2 is below 49900");
        dismiss_hold(&state.db, "cs_dismiss").await.unwrap();
        assert_eq!(db::list_holds(&state.db, true).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn holds_report_lists_holds_dead_mail_and_revocations() {
        let state = test_state().await;
        db::insert_hold(&state.db, "cs_h", "missing_sku", None)
            .await
            .unwrap();
        db::insert_hold(&state.db, "charge:ch_x", "lookup_failed:permanent", None)
            .await
            .unwrap();
        fulfill::fulfill_paid_session(&state, &paid_session("cs_r", SKU))
            .await
            .unwrap();
        db::insert_hold(&state.db, "cs_r", "refund:ch_1", None)
            .await
            .unwrap();
        sqlx::query("UPDATE holds SET created_at = 1000")
            .execute(&state.db)
            .await
            .unwrap();
        sqlx::query("UPDATE licenses SET revoked_at = 1700000000")
            .execute(&state.db)
            .await
            .unwrap();

        let out = holds_report(&state.db, false, 1000 + 3 * 3600)
            .await
            .unwrap();
        assert_eq!(
            out,
            "Open holds: 2\n     3h  open      cs_h  missing_sku\n\
             \x20    3h  open      charge:ch_x  lookup_failed:permanent\nDead mail: 0\n\
             Revoked licences: 1\n  2023-11-14 22:13 UTC  cs_r  refund:ch_1\n"
        );
    }

    /// A v1 blob for product `acme` from the Ed25519-only issuer, and its allowlist hash.
    pub(crate) const V1_BLOB: &str = "T1BMQgGiYWNYzaxhdgFqbGljZW5zZV9pZHggMDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmZoY3VzdG9tZXJpQWNtZSBHbWJIZWVtYWlscmFkbWluQGFjbWUuZXhhbXBsZWR0aWVyaGJ1c2luZXNzZ3Byb2R1Y3RkYWNtZWlpc3N1ZWRfYXQaZVPxAGpleHBpcmVzX2F0GmtJ0gBoZmVhdHVyZXOCZG9yZ3Nkc2FtbGhtYXhfb3JncxgyaW1heF9zZWF0cwpkbm90ZWZnb2xkZW5hc1hA2ySaM1DgrE/24bQsgCSbul9aJdFJZyxSl8Ff/smZ4LvcxB/j0cjkq1sLuAe1y/FXXm8buXUsOubMFAgNgJ2JDQ==";
    const V1_HASH: &str = "32ff5cf62bb978d35edde1a97c09caee3160c5adf7a8466b04bdf41b8120c0b4";

    /// The v1 web key `V1_BLOB` verifies against, as `web-public.bin` would hold it.
    pub(crate) fn v1_web_keys() -> HashMap<String, [u8; 32]> {
        let hex = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
        let key: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        HashMap::from([("acme".to_string(), key.try_into().unwrap())])
    }

    /// `V1_BLOB` with one signature character changed: the right shape, a junk signature.
    fn forged_v1() -> String {
        let mut chars: Vec<char> = V1_BLOB.chars().collect();
        let at = chars.len() - 30;
        chars[at] = if chars[at] == 'A' { 'B' } else { 'A' };
        chars.into_iter().collect()
    }

    /// Stores `V1_BLOB` as the licence for `session`.
    pub(crate) async fn insert_v1(pool: &SqlitePool, session: &str, license_id: &str) {
        insert_blob(pool, session, license_id, V1_BLOB).await;
    }

    async fn insert_blob(pool: &SqlitePool, session: &str, license_id: &str, blob: &str) {
        let rec = StoredLicense {
            stripe_session_id: session.into(),
            license_id: license_id.into(),
            product: "acme".into(),
            sku: SKU.into(),
            customer: "Acme GmbH".into(),
            email: "admin@acme.example".into(),
            blob: blob.into(),
            issued_at: 1_700_000_000,
            amount_total: None,
            amount_subtotal: None,
            amount_tax: None,
            currency: None,
            country: None,
            vat_id: None,
            tax_exemption: None,
            revoked_at: None,
            revoked_reason: None,
        };
        db::insert_or_get(pool, &rec, &[]).await.unwrap();
    }

    #[tokio::test]
    async fn reissue_resigns_live_v1_licences_once_and_keeps_them_allowlisted() {
        let state = test_state().await;
        insert_v1(&state.db, "cs_v1", "lic_v1").await;
        insert_v1(&state.db, "cs_v1_revoked", "lic_v1_revoked").await;
        db::insert_hold(&state.db, "cs_v1_revoked", "refund:ch_1", None)
            .await
            .unwrap();
        fulfill::fulfill_paid_session(&state, &paid_session("cs_v2", SKU))
            .await
            .unwrap();
        let v2_before = db::get_by_session(&state.db, "cs_v2")
            .await
            .unwrap()
            .unwrap()
            .blob;

        let expected = format!("{V1_HASH}  lic_v1\n");
        assert_eq!(allowlist_report(&state.db, "acme").await.unwrap(), expected);

        let legacy = v1_web_keys();
        let done = reissue_v1(&state.db, &state.signing, &legacy)
            .await
            .unwrap();
        assert_eq!(
            done,
            Reissued {
                resigned: 1,
                ..Reissued::default()
            }
        );
        let stored = db::get_by_session(&state.db, "cs_v1")
            .await
            .unwrap()
            .unwrap();
        let verifier = signetlib::Verifier::new(vec![state.signing["acme"].trusted_key().clone()]);
        let claims = verifier.verify(&stored.blob).unwrap();
        assert_eq!(claims.license_id, "00112233445566778899aabbccddeeff");
        assert_eq!(claims.expires_at, Some(1_800_000_000));
        let row = db::live_blobs(&state.db, Some("acme"))
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.stripe_session_id == "cs_v1")
            .unwrap();
        assert_eq!(row.legacy_blob.as_deref(), Some(V1_BLOB));

        let revoked = db::list_revoked(&state.db).await.unwrap();
        assert_eq!(revoked[0].blob, V1_BLOB);
        let v2_after = db::get_by_session(&state.db, "cs_v2")
            .await
            .unwrap()
            .unwrap()
            .blob;
        assert_eq!(v2_after, v2_before);

        assert_eq!(allowlist_report(&state.db, "acme").await.unwrap(), expected);
        assert_eq!(allowlist_report(&state.db, "globex").await.unwrap(), "");
        assert_eq!(
            reissue_v1(&state.db, &state.signing, &legacy)
                .await
                .unwrap(),
            Reissued::default()
        );
    }

    #[tokio::test]
    async fn reissue_never_signs_a_forged_row_and_carries_on() {
        let state = test_state().await;
        insert_blob(&state.db, "cs_forged", "lic_forged", &forged_v1()).await;
        insert_v1(&state.db, "cs_v1", "lic_v1").await;

        let done = reissue_v1(&state.db, &state.signing, &v1_web_keys())
            .await
            .unwrap();
        assert_eq!(done.resigned, 1);
        assert_eq!(
            done.failed,
            ["session cs_forged, licence lic_forged: decode license blob: license signature did not verify"]
        );
        let forged = db::get_by_session(&state.db, "cs_forged")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(forged.blob, forged_v1());
        assert_eq!(
            codec::blob_version(
                &db::get_by_session(&state.db, "cs_v1")
                    .await
                    .unwrap()
                    .unwrap()
                    .blob
            )
            .unwrap(),
            signetlib::claims::BLOB_VERSION
        );

        let again = reissue_v1(&state.db, &state.signing, &v1_web_keys())
            .await
            .unwrap();
        assert_eq!((again.resigned, again.failed.len()), (0, 1));
    }

    #[tokio::test]
    async fn reissue_without_a_v1_web_key_signs_nothing() {
        let state = test_state().await;
        insert_v1(&state.db, "cs_v1", "lic_v1").await;
        let done = reissue_v1(&state.db, &state.signing, &HashMap::new())
            .await
            .unwrap();
        assert_eq!(
            done.failed,
            ["session cs_v1, licence lic_v1: no v1 web key acme/web-public.bin to check it against"]
        );
        assert_eq!(
            db::get_by_session(&state.db, "cs_v1")
                .await
                .unwrap()
                .unwrap()
                .blob,
            V1_BLOB
        );
    }

    #[tokio::test]
    async fn replace_blob_leaves_a_revoked_licence_alone() {
        let state = test_state().await;
        insert_v1(&state.db, "cs_v1", "lic_v1").await;
        db::insert_hold(&state.db, "cs_v1", "refund:ch_1", None)
            .await
            .unwrap();
        assert!(!db::replace_blob(&state.db, "cs_v1", V1_BLOB, "v2-blob")
            .await
            .unwrap());
        let revoked = db::list_revoked(&state.db).await.unwrap();
        assert_eq!(revoked[0].blob, V1_BLOB);
    }

    #[tokio::test]
    async fn reissue_skips_a_category_without_a_key() {
        let mut state = test_state().await;
        insert_v1(&state.db, "cs_v1", "lic_v1").await;
        let mut signing = (*state.signing).clone();
        signing.remove("acme");
        state.signing = std::sync::Arc::new(signing);
        assert_eq!(
            reissue_v1(&state.db, &state.signing, &v1_web_keys())
                .await
                .unwrap(),
            Reissued {
                skipped: 1,
                ..Reissued::default()
            }
        );
        assert_eq!(
            db::get_by_session(&state.db, "cs_v1")
                .await
                .unwrap()
                .unwrap()
                .blob,
            V1_BLOB
        );
    }

    #[test]
    fn age_is_human_readable() {
        assert_eq!(age(-5), "0s");
        assert_eq!(age(59), "59s");
        assert_eq!(age(60), "1m");
        assert_eq!(age(3 * 3600 + 59), "3h");
        assert_eq!(age(2 * 86_400), "2d");
    }
}
