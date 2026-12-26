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
use crate::events;
use crate::fulfill::{self, FulfillOutcome, Payment};
use crate::outbox;
use crate::state::AppState;

const RELEASE_USAGE: &str = "usage: signet-shop release <session_id>";
const RESEND_USAGE: &str = "usage: signet-shop resend <session_id>";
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
    let dead = db::dead_mail(pool).await?;
    writeln!(out, "Dead mail: {}", dead.len())?;
    for m in &dead {
        writeln!(
            out,
            "  {}  {}  {}",
            outbox::session_of(m).as_deref().unwrap_or("-"),
            m.kind,
            m.recipient
        )?;
    }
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

/// `signet-shop resend <session_id>`. The running server sends the mail.
pub async fn resend(session_id: Option<&str>) -> Result<()> {
    let id = session_id.ok_or_else(|| anyhow!(RESEND_USAGE))?;
    let state = AppState::build(AppConfig::from_env()?).await?;
    let to = resend_licence(&state, id).await?;
    println!("Licence mail for {id} queued to {to}");
    Ok(())
}

/// Queues the licence mail again and returns its recipient.
async fn resend_licence(state: &AppState, session_id: &str) -> Result<String> {
    let rec = db::get_by_session(&state.db, session_id)
        .await?
        .ok_or_else(|| anyhow!("no licence for {session_id}"))?;
    if let Some(reason) = &rec.revoked_reason {
        bail!("the licence for {session_id} is revoked: {reason}");
    }
    let mail = outbox::rows_for(state, &rec)
        .into_iter()
        .find(|m| m.kind == outbox::LICENSE)
        .ok_or_else(|| anyhow!("mail is off, or the sale has no address"))?;
    db::queue_mail(&state.db, &mail).await?;
    Ok(mail.recipient)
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
    Ok(
        if id.starts_with("dispute:") || id.starts_with("inquiry:") {
            format!("notice {id} closed; the dispute itself is answered in the Stripe Dashboard")
        } else if id.starts_with("charge:") {
            format!(
                "hold {id} closed: it recorded a refund or dispute that could not be matched to a \
             sale; check the charge in Stripe and revoke any licence by hand"
            )
        } else {
            format!("hold {id} closed without a licence")
        },
    )
}

/// The session's hold, dismissed or not; an error without one, when a licence came of it, or when
/// it records a refund or dispute.
async fn releasable(state: &AppState, session_id: &str) -> Result<db::Hold> {
    let hold = db::hold_without_licence(&state.db, session_id)
        .await?
        .ok_or_else(|| anyhow!("no hold to release for {session_id}"))?;
    if db::is_reversed(&hold.reason) {
        bail!(
            "hold for {session_id} records {}: the payment was refunded or disputed, not releasing",
            hold.reason
        );
    }
    Ok(hold)
}

/// Mints the licence for a held, paid session without the economics check,
/// resolving the hold and queueing its mail in one transaction.
pub(crate) async fn release_paid(state: &AppState, session: &SessionInfo) -> Result<StoredLicense> {
    let hold = releasable(state, &session.id).await?;
    if !fulfill::is_ours(session) {
        bail!("session {} does not carry this shop's tag", session.id);
    }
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
    // The dispute replaced whatever the sale was held for, so that gets its say first.
    if hold.reason.starts_with("dispute_over:") {
        if let Err(reason) = fulfill::prepare(state, session, false) {
            db::set_hold_reason(&state.db, &session.id, &reason.to_string()).await?;
            bail!(
                "{} was also held for {reason}; run the command again to release it anyway",
                session.id
            );
        }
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
    let t = run_reconcile(&state, since)
        .await
        .context("list sales and reversals")?;
    println!(
        "Paid sessions since {date}:\n  fulfilled:       {}\n  already present: {}\n  \
         held:            {}\nRefunds and disputes checked: {}\nErrors: {}",
        t.fulfilled, t.present, t.held, t.reversals, t.errors
    );
    if t.refused {
        bail!("Stripe refused the key; the run stopped");
    }
    if t.errors > 0 {
        bail!("{} item(s) failed; see the log", t.errors);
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
    /// Refunded or disputed charges checked, other services' included.
    reversals: usize,
    errors: usize,
    /// Stripe refused the key, which ends the run.
    refused: bool,
}

impl Tally {
    fn failed(&mut self, what: &str, e: &anyhow::Error) {
        tracing::error!("reconcile: {what} failed: {e:#}");
        self.errors += 1;
        self.refused |= e
            .downcast_ref::<stripe_edge::Error>()
            .is_some_and(stripe_edge::Error::key_refused);
    }
}

/// The hold a refused key opens.
const KEY_HOLD: &str = "stripe:key";

const RECONCILE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
const RECONCILE_RETRY: Duration = Duration::from_secs(60 * 60);
/// Sessions and refunds, by creation. Outlasts Stripe's retries and slow payment methods.
const RECONCILE_LOOKBACK: chrono::Duration = chrono::Duration::days(30);
/// A buyer can dispute a payment for 120 days.
const DISPUTE_LOOKBACK: chrono::Duration = chrono::Duration::days(120);

/// Applies what no webhook delivered: at startup, then daily, or an hour after a run with errors.
pub async fn reconcile_loop(state: AppState) {
    loop {
        check_prices(&state).await;
        let since = (Utc::now() - RECONCILE_LOOKBACK).timestamp();
        let t = run_reconcile(&state, since).await.unwrap_or_else(|e| {
            let mut t = Tally::default();
            t.failed("listing paid sessions", &e);
            t
        });
        tracing::info!(
            fulfilled = t.fulfilled,
            present = t.present,
            held = t.held,
            reversals = t.reversals,
            errors = t.errors,
            "reconciled"
        );
        if t.refused || t.errors == 0 {
            if let Err(e) = note_key(&state, t.refused).await {
                tracing::error!("key notice not updated: {e:#}");
            }
        }
        let ok = t.errors == 0;
        match db::list_holds(&state.db, false).await {
            Ok(open) if open.is_empty() => {}
            Ok(open) => tracing::error!(open = open.len(), "holds wait for the operator"),
            Err(e) => tracing::error!("open holds not counted: {e:#}"),
        }
        tokio::time::sleep(if ok { RECONCILE_EVERY } else { RECONCILE_RETRY }).await;
    }
}

/// The shop starts without asking Stripe about its prices, so a bad one is reported here.
async fn check_prices(state: &AppState) {
    let ids: Vec<String> = state
        .catalog
        .skus
        .iter()
        .map(|s| s.stripe_price_id.clone())
        .collect();
    match state.stripe.inactive_prices(&ids).await {
        Ok(bad) if bad.is_empty() => {}
        Ok(bad) => tracing::error!(?bad, "catalog prices are archived or unknown in Stripe"),
        Err(e) => tracing::warn!("catalog prices not checked: {e}"),
    }
}

/// Fulfils the paid sessions created since `since`, then moves the sales behind refunds and
/// disputes to what Stripe reports. An earlier `since` widens their windows: it names an outage.
async fn run_reconcile(state: &AppState, since: i64) -> Result<Tally> {
    let sessions = state.stripe.paid_sessions_since(since).await?;
    let sessions = without_resolved_holds(&state.db, sessions).await?;
    let mut t = reconcile_sessions(state, &sessions).await;
    if t.refused {
        return Ok(t);
    }
    let start = |lookback: chrono::Duration| (Utc::now() - lookback).timestamp().min(since);
    let listed = state
        .stripe
        .reversed_charges_since(start(RECONCILE_LOOKBACK), start(DISPUTE_LOOKBACK));
    match listed.await {
        Ok(charges) => reconcile_charges(state, &charges, &mut t).await,
        Err(e) => t.failed("listing refunds and disputes", &e.into()),
    }
    Ok(t)
}

/// A refused key records nothing per sale, so the operator hears about the key itself. The date
/// lets the notice open again for a later refusal.
async fn note_key(state: &AppState, refused: bool) -> Result<()> {
    if refused {
        let reason = format!("stripe refused the key, {}", Utc::now().date_naive());
        if db::open_hold(&state.db, KEY_HOLD).await?.is_none() {
            events::hold(state, KEY_HOLD, &reason).await?;
        }
    } else {
        db::resolve_hold(&state.db, KEY_HOLD).await?;
    }
    Ok(())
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

/// Runs each paid session of this shop through the webhook's fulfil path.
async fn reconcile_sessions(state: &AppState, sessions: &[SessionInfo]) -> Tally {
    let mut t = Tally::default();
    for s in sessions.iter().filter(|s| fulfill::is_ours(s)) {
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
            Err(e) => t.failed("fulfil", &e),
        }
        if t.refused {
            break;
        }
    }
    t
}

/// Runs each refunded or disputed charge through the webhook's path.
async fn reconcile_charges(state: &AppState, charges: &[String], t: &mut Tally) {
    for id in charges {
        if t.refused {
            break;
        }
        t.reversals += 1;
        if let Err(e) = events::charge_reversed(state, id).await {
            t.failed("reversal", &e);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::events::tests::{charge_lookup, notices, stub_charge};
    use crate::fulfill::tests::{charge_info, paid_session, stubbed_state, test_state};
    use crate::outbox::tests::{with_mail, TestMailer};
    use stripe_edge::DisputeState;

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
                ..Tally::default()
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

    /// Sold long ago, so no session listed today leads to it.
    #[tokio::test]
    async fn reconcile_revokes_and_reinstates_an_old_sale() {
        let mut state = with_mail(test_state().await, &TestMailer::default());
        state.lookups.charge = charge_lookup;
        let s = paid_session("cs_old_sale", SKU);
        fulfill::fulfill_paid_session(&state, &s).await.unwrap();
        let mut mails = vec![];
        for (dispute, revoked) in [
            (DisputeState::Open, true),
            (DisputeState::Over, false),
            (DisputeState::Over, false),
        ] {
            stub_charge(&s, [charge_info("ch_old_sale", 0, &[("du_old", dispute)])]);
            let mut t = Tally::default();
            let ids = ["ch_old_sale".to_string(), "ch_somebody_elses".to_string()];
            reconcile_charges(&state, &ids, &mut t).await;
            assert_eq!((t.reversals, t.errors), (2, 0));
            let lic = db::get_by_session(&state.db, &s.id).await.unwrap().unwrap();
            assert_eq!(lic.revoked_at.is_some(), revoked);
            mails.push(notices(&state).await);
        }
        assert_eq!(
            mails,
            [2, 3, 3],
            "revoked and disputed, reinstated, nothing to do"
        );
    }

    #[tokio::test]
    async fn a_refused_key_opens_one_notice_until_it_works() {
        let state = with_mail(test_state().await, &TestMailer::default());
        note_key(&state, true).await.unwrap();
        note_key(&state, true).await.unwrap();
        assert_eq!(notices(&state).await, 1);
        assert!(db::open_hold(&state.db, KEY_HOLD).await.unwrap().is_some());
        note_key(&state, false).await.unwrap();
        assert!(db::open_hold(&state.db, KEY_HOLD).await.unwrap().is_none());
    }

    /// The dispute overwrote the underpayment; the first release brings it back.
    #[tokio::test]
    async fn a_release_after_a_won_dispute_names_what_else_was_wrong() {
        let state = test_state().await;
        let mut s = paid_session("cs_under_and_disputed", SKU);
        s.amount_total = Some(1);
        db::insert_hold(&state.db, &s.id, "dispute_over:ch_1", None)
            .await
            .unwrap();
        let err = release_paid(&state, &s).await.unwrap_err();
        assert!(err.to_string().contains("amount 1 is below"), "{err:#}");
        release_paid(&state, &s).await.unwrap();
    }

    #[tokio::test]
    async fn reconcile_retries_a_failed_lookup() {
        let state = stubbed_state().await;
        let mut s = paid_session("cs_failed_lookup", SKU);
        s.payment_intent_id = Some("pi_permanent".into());
        assert_eq!(reconcile_sessions(&state, &[s.clone()]).await.held, 1);
        let reason = async || {
            let hold = db::open_hold(&state.db, &s.id).await.unwrap();
            hold.map(|h| h.reason)
        };
        assert_eq!(reason().await.as_deref(), Some("lookup_failed"));

        s.payment_intent_id = Some("pi_refunded".into());
        assert_eq!(reconcile_sessions(&state, &[s.clone()]).await.held, 1);
        assert_eq!(reason().await.as_deref(), Some("refund:ch_refunded"));

        let mut s = paid_session("cs_failed_then_read", SKU);
        s.payment_intent_id = Some("pi_permanent".into());
        reconcile_sessions(&state, &[s.clone()]).await;
        s.payment_intent_id = Some("pi_clean".into());
        assert_eq!(reconcile_sessions(&state, &[s.clone()]).await.fulfilled, 1);
        assert!(db::open_hold(&state.db, &s.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn reconcile_stops_on_a_refused_key() {
        let mut state = stubbed_state().await;
        state.lookups.charge = charge_lookup;
        let sold = paid_session("cs_before_refusal", SKU);
        let mut refused = paid_session("cs_at_refusal", SKU);
        refused.payment_intent_id = Some("pi_key_refused".into());
        let after = paid_session("cs_after_refusal", SKU);
        let mut t = reconcile_sessions(&state, &[sold, refused, after]).await;
        assert_eq!((t.fulfilled, t.errors, t.refused), (1, 1, true));
        reconcile_charges(&state, &["ch_any".into()], &mut t).await;
        assert_eq!(t.reversals, 0);
        assert!(db::list_holds(&state.db, true).await.unwrap().is_empty());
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
        assert_eq!(err.to_string(), "no hold to release for cs_nohold");

        let mut s = paid_session("cs_unpaid", SKU);
        s.metadata.remove("sku");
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
    async fn resend_queues_the_licence_mail_again() {
        let state = with_mail(test_state().await, &TestMailer::default());
        let s = paid_session("cs_resend", SKU);
        fulfill::fulfill_paid_session(&state, &s).await.unwrap();
        let licences = async || -> i64 {
            sqlx::query_scalar("SELECT COUNT(*) FROM mail_outbox WHERE kind = 'license'")
                .fetch_one(&state.db)
                .await
                .unwrap()
        };
        assert_eq!(licences().await, 1);
        let to = resend_licence(&state, &s.id).await.unwrap();
        assert_eq!((to.as_str(), licences().await), ("buyer@acme.example", 2));

        assert!(resend_licence(&state, "cs_unknown").await.is_err());
        db::insert_hold(&state.db, &s.id, "refund:ch_1", None)
            .await
            .unwrap();
        let err = resend_licence(&state, &s.id).await.unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err:#}");
        assert_eq!(licences().await, 2);
    }

    #[tokio::test]
    async fn release_takes_a_dismissed_hold() {
        let state = test_state().await;
        let mut s = paid_session("cs_dismissed_by_mistake", SKU);
        s.amount_total = Some(1);
        fulfill::fulfill_paid_session(&state, &s).await.unwrap();
        dismiss_hold(&state.db, &s.id).await.unwrap();
        release_paid(&state, &s).await.unwrap();
        assert!(matches!(
            fulfill::fulfill_paid_session(&state, &s).await.unwrap(),
            FulfillOutcome::Ready { .. }
        ));
        assert!(release_paid(&state, &s).await.is_err(), "released once");
    }

    /// Neither a reload of the success page nor a refund wakes a dismissed sale.
    #[tokio::test]
    async fn a_dismissed_sale_stays_dismissed() {
        let mut state = with_mail(test_state().await, &TestMailer::default());
        state.lookups.charge = charge_lookup;
        let mut s = paid_session("cs_dismiss", SKU);
        s.amount_total = Some(1);
        fulfill::fulfill_paid_session(&state, &s).await.unwrap();
        let msg = dismiss_hold(&state.db, "cs_dismiss").await.unwrap();
        assert_eq!(msg, "hold cs_dismiss closed without a licence");
        let mailed = notices(&state).await;

        s.amount_total = Some(49900);
        assert!(matches!(
            fulfill::fulfill_paid_session(&state, &s).await.unwrap(),
            FulfillOutcome::Held
        ));
        stub_charge(&s, [charge_info("ch_dismissed", 49900, &[])]);
        events::charge_reversed(&state, "ch_dismissed")
            .await
            .unwrap();
        assert!(db::open_hold(&state.db, &s.id).await.unwrap().is_none());
        assert!(db::get_by_session(&state.db, &s.id)
            .await
            .unwrap()
            .is_none());
        assert_eq!(notices(&state).await, mailed);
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
