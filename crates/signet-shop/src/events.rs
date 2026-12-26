use anyhow::{bail, Result};
use stripe_edge::{ChargeInfo, DisputeState, Event, SessionInfo};

use crate::db;
use crate::fulfill::{self, FulfillOutcome};
use crate::outbox;
use crate::state::AppState;

/// Applies one verified webhook event. An `Err` is retryable; everything that
/// retrying cannot fix is logged and returns `Ok`.
pub async fn handle(state: &AppState, event: Event) -> Result<()> {
    match event {
        Event::SessionCompleted {
            event_id,
            session_id,
            ..
        } => {
            let session = match (state.lookups.session)(state, &session_id).await {
                Ok(Some(s)) => s,
                Ok(None) => {
                    tracing::warn!(%event_id, "completed session not found in Stripe");
                    hold(state, &session_id, "lookup_failed:session").await?;
                    return Ok(());
                }
                Err(e) if fulfill::is_final(&e) => {
                    tracing::error!(%event_id, "session lookup failed: {e}");
                    hold(state, &session_id, "lookup_failed:session").await?;
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            };
            if !fulfill::is_ours(&session) {
                tracing::info!(%event_id, "a session without this shop's tag is not fulfilled");
                return Ok(());
            }
            let outcome = match fulfill::fulfill_paid_session(state, &session).await? {
                FulfillOutcome::Ready { .. } => "ready",
                FulfillOutcome::Pending => "pending",
                FulfillOutcome::Held => "held",
            };
            tracing::info!(%event_id, outcome, "checkout session completed");
        }
        Event::SessionFailed { event_id, .. } => {
            tracing::info!(%event_id, "checkout async payment failed");
        }
        Event::SessionExpired { event_id, .. } => {
            tracing::info!(%event_id, "checkout session expired");
        }
        Event::Refunded {
            event_id,
            charge_id,
            ..
        }
        | Event::Disputed {
            event_id,
            charge_id,
            ..
        } => {
            tracing::info!(%event_id, %charge_id, "charge refunded or disputed");
            charge_reversed(state, &charge_id).await?;
        }
        Event::InvoiceFinalizationFailed { event_id, .. } => {
            tracing::info!(%event_id, "invoice event not handled");
        }
        Event::Subscription { event_id, .. } => {
            tracing::info!(%event_id, "subscription event not handled");
        }
        Event::Ignored { event_id, kind } => {
            tracing::debug!(%event_id, %kind, "webhook event ignored");
        }
    }
    Ok(())
}

/// Moves the sale behind a charge to what Stripe reports for it: refund events, dispute events and
/// the reconcile all end here. Another service's charge is ignored.
pub(crate) async fn charge_reversed(state: &AppState, charge_id: &str) -> Result<()> {
    if let Some((session, charge)) = resolve(state, charge_id).await? {
        converge(state, &session, charge).await?;
    }
    Ok(())
}

/// This shop's session behind a charge: tagged, or one it sold before sessions carried a tag.
/// `None` for another service's session,
/// a charge with no session (not a Checkout sale), and a permanent lookup
/// failure, which holds `charge:<id>`. Stripe failures that may pass propagate.
async fn resolve(state: &AppState, charge_id: &str) -> Result<Option<(SessionInfo, ChargeInfo)>> {
    let hold_id = format!("charge:{charge_id}");
    match (state.lookups.charge)(state, charge_id).await {
        Ok(Some((session, charge))) => {
            if !fulfill::is_ours(&session)
                && (session.metadata.contains_key("service")
                    || db::get_by_session(&state.db, &session.id).await?.is_none())
            {
                tracing::debug!(%charge_id, "charge belongs to another service");
                return Ok(None);
            }
            // From an earlier lookup that failed.
            db::resolve_hold(&state.db, &hold_id).await?;
            Ok(Some((session, charge)))
        }
        Ok(None) => {
            tracing::debug!(%charge_id, "charge has no checkout session");
            Ok(None)
        }
        Err(e) if fulfill::is_final(&e) => {
            tracing::error!(%charge_id, "charge lookup failed: {e}");
            hold(state, &hold_id, "lookup_failed:permanent").await?;
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// SQLite's write lock cannot be held across a Stripe call, so after a write that changed
/// something the charge is read again, until it says what the database says.
async fn converge(state: &AppState, session: &SessionInfo, mut charge: ChargeInfo) -> Result<()> {
    for _ in 0..3 {
        if !apply(state, session, &charge).await? {
            return dispute_notices(state, &charge).await;
        }
        charge = match resolve(state, &charge.id).await? {
            Some((_, c)) => c,
            None => return Ok(()),
        };
    }
    bail!("charge {} changed on every read", charge.id)
}

/// Revokes or reinstates; `true` when that changed something.
async fn apply(state: &AppState, session: &SessionInfo, charge: &ChargeInfo) -> Result<bool> {
    let id = &session.id;
    let Some(reason) = fulfill::reversal(charge) else {
        let reinstated = outbox::hold_row(state, id, "licence reinstated, the dispute is over");
        let releasable =
            outbox::hold_row(state, id, "the dispute is over, the sale can be released");
        let changed = db::clear_dispute(&state.db, id, reinstated, releasable).await?;
        if changed {
            tracing::warn!(charge = %charge.id, "dispute over, sale stands again");
        }
        return Ok(changed);
    };
    if db::is_dismissed(&state.db, id).await? {
        return Ok(false);
    }
    // Hold first: a concurrent release then refuses, or has stored the licence the insert below
    // revokes.
    if db::mark_hold_reversed(&state.db, id, &reason).await? {
        tracing::warn!(%reason, "held sale reversed, release refused");
        return Ok(true);
    }
    let notify = match db::get_by_session(&state.db, id).await? {
        Some(_) => outbox::hold_row(state, id, &format!("licence revoked, {reason}")),
        None => None,
    };
    let changed = db::insert_hold(&state.db, id, &reason, notify).await?;
    if changed {
        tracing::warn!(%reason, "licence revoked or reversal recorded");
    }
    Ok(changed)
}

/// One notice per dispute while it can be answered, closed once it is decided.
async fn dispute_notices(state: &AppState, charge: &ChargeInfo) -> Result<()> {
    for d in &charge.disputes {
        let (inquiry, dispute) = (format!("inquiry:{}", d.id), format!("dispute:{}", d.id));
        let (id, state_text) = match d.state {
            DisputeState::Inquiry => (inquiry, "inquiry"),
            DisputeState::Open => (dispute, "open"),
            DisputeState::Lost | DisputeState::Over => {
                db::resolve_hold(&state.db, &inquiry).await?;
                db::resolve_hold(&state.db, &dispute).await?;
                continue;
            }
        };
        let reason = format!("{state_text} on charge {}", charge.id);
        let notify = outbox::hold_row(state, &id, &reason);
        if db::notice_once(&state.db, &id, &reason, notify).await? {
            tracing::error!(%id, %reason, "dispute to answer");
        }
    }
    Ok(())
}

/// Records a hold with the operator notice.
pub(crate) async fn hold(state: &AppState, id: &str, reason: &str) -> Result<()> {
    let notify = outbox::hold_row(state, id, reason);
    if db::insert_hold(&state.db, id, reason, notify).await? {
        tracing::error!(%id, %reason, "hold recorded");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::sync::{LazyLock, Mutex};

    use stripe_edge::DisputeState::{Inquiry, Lost, Open, Over};

    use super::*;
    use crate::fulfill::tests::{charge_info, paid_session, refused, test_state};
    use crate::outbox::tests::{with_mail, TestMailer};
    use crate::state::Lookup;

    const SKU: &str = "acme-business-annual";

    type Reads = VecDeque<(SessionInfo, ChargeInfo)>;
    static CHARGES: LazyLock<Mutex<HashMap<String, Reads>>> = LazyLock::new(Default::default);

    /// Serves `reads` for their charge one after the other, the last one from then on. Charge ids
    /// are shared across tests.
    pub(crate) fn stub_charge(session: &SessionInfo, reads: impl IntoIterator<Item = ChargeInfo>) {
        let reads: Reads = reads.into_iter().map(|c| (session.clone(), c)).collect();
        let id = reads[0].1.id.clone();
        CHARGES.lock().unwrap().insert(id, reads);
    }

    /// A charge id nothing was stubbed for has no session; `ch_key_refused` is a refused key.
    pub(crate) fn charge_lookup<'a>(
        _: &'a AppState,
        id: &'a str,
    ) -> Lookup<'a, Option<(SessionInfo, ChargeInfo)>> {
        let found = CHARGES.lock().unwrap().get_mut(id).map(|reads| {
            if reads.len() > 1 {
                reads.pop_front().unwrap()
            } else {
                reads[0].clone()
            }
        });
        Box::pin(async move {
            if id == "ch_key_refused" {
                return Err(refused());
            }
            Ok(found)
        })
    }

    async fn state() -> AppState {
        let mut state = with_mail(test_state().await, &TestMailer::default());
        state.lookups.charge = charge_lookup;
        state
    }

    /// A sold licence for a fresh session `cs_<name>`.
    async fn sold(state: &AppState, name: &str) -> SessionInfo {
        let s = paid_session(&format!("cs_{name}"), SKU);
        assert!(matches!(
            fulfill::fulfill_paid_session(state, &s).await.unwrap(),
            FulfillOutcome::Ready { .. }
        ));
        s
    }

    fn refunded(charge_id: &str) -> Event {
        Event::Refunded {
            event_id: "evt_r".into(),
            charge_id: charge_id.into(),
            payment_intent_id: Some("pi_1".into()),
        }
    }

    fn disputed(charge_id: &str) -> Event {
        Event::Disputed {
            event_id: "evt_d".into(),
            dispute_id: "du_1".into(),
            charge_id: charge_id.into(),
            payment_intent_id: Some("pi_1".into()),
        }
    }

    async fn revoked_reason(state: &AppState, s: &SessionInfo) -> Option<String> {
        db::get_by_session(&state.db, &s.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_reason
    }

    /// Operator mails queued so far.
    pub(crate) async fn notices(state: &AppState) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM mail_outbox WHERE kind = 'hold_notice'")
            .fetch_one(&state.db)
            .await
            .unwrap()
    }

    async fn open_ids(state: &AppState) -> Vec<String> {
        let holds = db::list_holds(&state.db, false).await.unwrap();
        holds.into_iter().map(|h| h.session_id).collect()
    }

    #[tokio::test]
    async fn full_refund_revokes_once() {
        let state = state().await;
        let s = sold(&state, "full_refund").await;
        stub_charge(&s, [charge_info("ch_full", 49900, &[])]);
        handle(&state, refunded("ch_full")).await.unwrap();
        let first = db::get_by_session(&state.db, &s.id).await.unwrap().unwrap();
        assert_eq!(first.revoked_reason.as_deref(), Some("refund:ch_full"));
        assert_eq!(notices(&state).await, 1);
        handle(&state, refunded("ch_full")).await.unwrap();
        handle(&state, disputed("ch_full")).await.unwrap();
        let again = db::get_by_session(&state.db, &s.id).await.unwrap().unwrap();
        assert_eq!(again.revoked_reason, first.revoked_reason);
        assert_eq!(again.revoked_at, first.revoked_at);
        assert_eq!(notices(&state).await, 1);
    }

    #[tokio::test]
    async fn a_partial_refund_records_nothing() {
        let state = state().await;
        let s = sold(&state, "partial").await;
        stub_charge(&s, [charge_info("ch_partial", 10000, &[])]);
        handle(&state, refunded("ch_partial")).await.unwrap();
        assert_eq!(revoked_reason(&state, &s).await, None);
        assert!(db::list_holds(&state.db, true).await.unwrap().is_empty());
        assert_eq!(notices(&state).await, 0);
    }

    #[tokio::test]
    async fn an_inquiry_holds_and_mails_once_without_revoking() {
        let state = state().await;
        let s = sold(&state, "inquiry").await;
        stub_charge(&s, [charge_info("ch_inq", 0, &[("du_inq", Inquiry)])]);
        for _ in 0..2 {
            handle(&state, disputed("ch_inq")).await.unwrap();
            assert_eq!(revoked_reason(&state, &s).await, None);
            assert_eq!(open_ids(&state).await, ["inquiry:du_inq"]);
            assert_eq!(notices(&state).await, 1);
        }
        stub_charge(&s, [charge_info("ch_inq", 0, &[("du_inq", Over)])]);
        handle(&state, disputed("ch_inq")).await.unwrap();
        assert!(open_ids(&state).await.is_empty());
        assert_eq!(notices(&state).await, 1);
    }

    #[tokio::test]
    async fn a_won_dispute_reinstates_and_mails_once() {
        let state = state().await;
        let s = sold(&state, "won").await;
        stub_charge(&s, [charge_info("ch_won", 0, &[("du_won", Open)])]);
        handle(&state, disputed("ch_won")).await.unwrap();
        handle(&state, disputed("ch_won")).await.unwrap();
        assert_eq!(
            revoked_reason(&state, &s).await.as_deref(),
            Some("dispute:ch_won")
        );
        assert_eq!(open_ids(&state).await, ["dispute:du_won"]);
        assert_eq!(notices(&state).await, 2, "the revocation and the dispute");

        stub_charge(&s, [charge_info("ch_won", 0, &[("du_won", Over)])]);
        for _ in 0..2 {
            handle(&state, disputed("ch_won")).await.unwrap();
            assert_eq!(revoked_reason(&state, &s).await, None);
            assert!(open_ids(&state).await.is_empty());
            assert_eq!(notices(&state).await, 3);
        }
    }

    #[tokio::test]
    async fn a_lost_dispute_stays_revoked() {
        let state = state().await;
        let s = sold(&state, "lost").await;
        for dispute in [Open, Lost] {
            stub_charge(&s, [charge_info("ch_lost", 0, &[("du_lost", dispute)])]);
            handle(&state, disputed("ch_lost")).await.unwrap();
        }
        assert!(revoked_reason(&state, &s).await.is_some());
        assert!(open_ids(&state).await.is_empty());
    }

    #[tokio::test]
    async fn a_won_dispute_leaves_a_refunded_licence_revoked() {
        let state = state().await;
        let s = sold(&state, "won_refunded").await;
        for (refund, dispute) in [(0, Open), (49900, Open), (49900, Over)] {
            stub_charge(&s, [charge_info("ch_wr", refund, &[("du_wr", dispute)])]);
            handle(&state, disputed("ch_wr")).await.unwrap();
            assert!(revoked_reason(&state, &s).await.is_some());
        }
    }

    #[tokio::test]
    async fn a_won_dispute_on_an_unfulfilled_sale_can_be_released() {
        let state = state().await;
        let s = paid_session("cs_unfulfilled", SKU);
        stub_charge(&s, [charge_info("ch_unf", 0, &[("du_unf", Open)])]);
        handle(&state, disputed("ch_unf")).await.unwrap();
        assert!(matches!(
            fulfill::fulfill_paid_session(&state, &s).await.unwrap(),
            FulfillOutcome::Held
        ));
        let err = crate::cli::release_paid(&state, &s).await.unwrap_err();
        assert!(err.to_string().contains("dispute:ch_unf"), "{err:#}");

        stub_charge(&s, [charge_info("ch_unf", 0, &[("du_unf", Over)])]);
        handle(&state, disputed("ch_unf")).await.unwrap();
        let hold = db::open_hold(&state.db, &s.id).await.unwrap().unwrap();
        assert_eq!(hold.reason, "dispute_over:ch_unf");
        assert_eq!(notices(&state).await, 2, "the dispute, then the way out");
        crate::cli::release_paid(&state, &s).await.unwrap();
        assert_eq!(revoked_reason(&state, &s).await, None);
    }

    /// The first read is from before the dispute was opened.
    #[tokio::test]
    async fn a_stale_clear_read_does_not_reinstate() {
        let state = state().await;
        let s = sold(&state, "stale").await;
        let open = charge_info("ch_stale", 0, &[("du_stale", Open)]);
        stub_charge(&s, [open.clone()]);
        handle(&state, disputed("ch_stale")).await.unwrap();

        stub_charge(&s, [charge_info("ch_stale", 0, &[]), open]);
        handle(&state, disputed("ch_stale")).await.unwrap();
        assert!(revoked_reason(&state, &s).await.is_some());
    }

    #[tokio::test]
    async fn a_charge_without_a_session_is_acknowledged() {
        let state = state().await;
        handle(&state, refunded("ch_unknown_here")).await.unwrap();
        handle(&state, disputed("ch_unknown_here")).await.unwrap();
        assert!(db::list_holds(&state.db, true).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn another_services_charge_records_nothing() {
        let state = state().await;
        for (name, tag) in [("cs_formshive", Some("formshive")), ("cs_untagged", None)] {
            let mut s = paid_session(name, SKU);
            s.metadata.remove("service");
            if let Some(tag) = tag {
                s.metadata.insert("service".into(), tag.into());
            }
            stub_charge(&s, [charge_info("ch_foreign", 49900, &[("du_f", Open)])]);
            handle(&state, refunded("ch_foreign")).await.unwrap();
            handle(&state, disputed("ch_foreign")).await.unwrap();
            assert!(db::list_holds(&state.db, true).await.unwrap().is_empty());
        }
    }

    /// Sold before sessions carried the tag.
    #[tokio::test]
    async fn an_old_untagged_sale_is_still_revoked() {
        let state = state().await;
        let mut s = sold(&state, "before_tags").await;
        s.metadata.remove("service");
        stub_charge(&s, [charge_info("ch_before_tags", 49900, &[])]);
        handle(&state, refunded("ch_before_tags")).await.unwrap();
        assert!(revoked_reason(&state, &s).await.is_some());
    }

    #[tokio::test]
    async fn a_failed_lookups_hold_closes_once_the_charge_is_read() {
        let state = state().await;
        let s = sold(&state, "lookup").await;
        hold(&state, "charge:ch_lookup", "lookup_failed:permanent")
            .await
            .unwrap();
        stub_charge(&s, [charge_info("ch_lookup", 0, &[])]);
        handle(&state, refunded("ch_lookup")).await.unwrap();
        assert!(open_ids(&state).await.is_empty());
    }

    #[tokio::test]
    async fn a_reversal_before_or_during_a_hold_blocks_release() {
        for (n, before_any_row) in [true, false].into_iter().enumerate() {
            for (kind, refund, disputes, reason) in [
                ("r", 49900, vec![], "refund"),
                ("d", 0, vec![("du_b", Open)], "dispute"),
            ] {
                let state = state().await;
                let charge = format!("ch_block_{kind}{n}");
                let mut s = paid_session(&format!("cs_block_{kind}{n}"), SKU);
                s.amount_total = Some(1);
                if !before_any_row {
                    fulfill::fulfill_paid_session(&state, &s).await.unwrap();
                }
                stub_charge(&s, [charge_info(&charge, refund, &disputes)]);
                handle(&state, refunded(&charge)).await.unwrap();
                assert!(matches!(
                    fulfill::fulfill_paid_session(&state, &s).await.unwrap(),
                    FulfillOutcome::Held
                ));
                let reason = format!("{reason}:{charge}");
                let hold = db::open_hold(&state.db, &s.id).await.unwrap().unwrap();
                assert_eq!(hold.reason, reason);
                let err = crate::cli::release_paid(&state, &s).await.unwrap_err();
                assert!(err.to_string().contains(&reason), "{err:#}");
                let rec = fulfill::prepare(&state, &s, true).unwrap();
                assert!(!db::release_hold(&state.db, &rec, &[]).await.unwrap());
                assert!(db::list_revoked(&state.db).await.unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn an_unreachable_stripe_or_a_refused_key_is_retryable() {
        let offline = test_state().await;
        assert!(handle(&offline, refunded("ch_any")).await.is_err());
        let state = state().await;
        assert!(handle(&state, refunded("ch_key_refused")).await.is_err());
        assert!(db::list_holds(&state.db, true).await.unwrap().is_empty());
    }
}
