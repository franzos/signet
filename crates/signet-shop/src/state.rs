use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result};
use signetlib::IssuerKey;
use stripe_edge::{ChargeInfo, SessionInfo};

use crate::catalog::Catalog;
use crate::config::AppConfig;
use crate::mail::{EmailConfig, MailService};

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<AppConfig>,
    pub catalog: Arc<Catalog>,
    pub stripe: stripe_edge::Stripe,
    pub signing: Arc<HashMap<String, IssuerKey>>,
    pub db: sqlx::SqlitePool,
    /// Purchase-email sender; `None` when no mail provider is configured.
    pub mail: Option<Arc<MailService>>,
    /// Bounds the Stripe calls strangers can cause, over all clients.
    pub stripe_calls: Arc<governor::DefaultDirectRateLimiter>,
    /// The Stripe reads fulfilment depends on; `StripeLookups::live()` outside tests.
    pub lookups: StripeLookups,
}

pub type Lookup<'a, T> = Pin<Box<dyn Future<Output = Result<T, stripe_edge::Error>> + Send + 'a>>;

/// A Stripe read keyed by one id.
pub type LookupFn<T> = for<'a> fn(&'a AppState, &'a str) -> Lookup<'a, T>;

/// Stripe reads as plain function pointers, so tests can stub them.
#[derive(Clone, Copy)]
pub struct StripeLookups {
    /// A Checkout Session by id; `None` when Stripe has no such session.
    pub session: LookupFn<Option<SessionInfo>>,
    /// A charge by id with the Checkout Session that paid it.
    pub charge: LookupFn<Option<(SessionInfo, ChargeInfo)>>,
    /// The latest charge of a payment intent.
    pub charge_for_intent: LookupFn<Option<ChargeInfo>>,
}

impl StripeLookups {
    /// Calls through `AppState::stripe`.
    pub fn live() -> Self {
        Self {
            session: |state, id| Box::pin(state.stripe.retrieve_session(id)),
            charge: live_charge,
            charge_for_intent: |state, pi| Box::pin(state.stripe.charge_for_payment_intent(pi)),
        }
    }
}

/// Fetches the charge, then the session by its payment intent.
fn live_charge<'a>(
    state: &'a AppState,
    charge_id: &'a str,
) -> Lookup<'a, Option<(SessionInfo, ChargeInfo)>> {
    Box::pin(async move {
        let charge = state.stripe.charge(charge_id).await?;
        let Some(pi) = charge.payment_intent_id.as_deref() else {
            return Ok(None);
        };
        let session = state.stripe.session_for_payment_intent(pi).await?;
        Ok(session.map(|s| (s, charge)))
    })
}

impl AppState {
    /// Load the catalog and signing keys, open and migrate the database, and build the Stripe
    /// client and the mail service. Makes no Stripe call, so sold licences stay downloadable
    /// while Stripe is unreachable.
    pub async fn build(cfg: AppConfig) -> Result<Self> {
        let catalog_path = crate::catalog::default_path();
        let catalog = crate::catalog::load(&catalog_path)?;
        catalog.ensure_provisioned()?;
        let signing = load_signing_keys(&cfg, &catalog)?;
        let db = crate::db::connect(&cfg.database_url).await?;
        let stripe = stripe_edge::Stripe::new(&cfg.stripe_api_key, crate::STRIPE_SERVICE)
            .context("STRIPE_API_KEY")?;
        cfg.require_https(stripe.livemode())?;
        tracing::info!(livemode = stripe.livemode(), "Stripe key read");
        let mail = match EmailConfig::load(&catalog_path, &|k| std::env::var(k).ok())? {
            Some(ec) if ec.enabled => {
                let mail = MailService::from_config(ec).context("build mail service")?;
                if mail.operator_address().is_none() {
                    tracing::warn!("no operator address is set; holds reach the log only");
                }
                Some(Arc::new(mail))
            }
            Some(_) => {
                tracing::info!("email is configured but disabled (enabled = false)");
                None
            }
            None => {
                tracing::warn!("no email provider configured; purchase emails are disabled");
                None
            }
        };
        Ok(Self {
            cfg: Arc::new(cfg),
            catalog: Arc::new(catalog),
            stripe,
            signing: Arc::new(signing),
            db,
            mail,
            stripe_calls: stripe_calls(),
            lookups: StripeLookups::live(),
        })
    }
}

/// Several apps share the account's Stripe rate limit: 5 a second, bursts of 20.
pub fn stripe_calls() -> Arc<governor::DefaultDirectRateLimiter> {
    use std::num::NonZeroU32;
    const PER_SECOND: NonZeroU32 = NonZeroU32::new(5).unwrap();
    const BURST: NonZeroU32 = NonZeroU32::new(20).unwrap();
    let quota = governor::Quota::per_second(PER_SECOND).allow_burst(BURST);
    Arc::new(governor::RateLimiter::direct(quota))
}

/// Load `keys/<category>/web-private.der` (the web signing key, never
/// the offline root `private.der`) for every category referenced by the
/// catalog. Fails fast at startup if a key is missing or malformed.
pub fn load_signing_keys(cfg: &AppConfig, catalog: &Catalog) -> Result<HashMap<String, IssuerKey>> {
    let mut map = HashMap::new();
    for category in catalog.category_ids() {
        let path = cfg.keys_dir.join(category).join("web-private.der");
        let key = IssuerKey::load(&path).with_context(|| {
            format!(
                "load web signing key {}: run `signet-issuer keygen --product {category} --web` \
                 and mount only web keys here (the root private.der stays offline)",
                path.display()
            )
        })?;
        map.insert(category.to_string(), key);
    }
    Ok(map)
}
