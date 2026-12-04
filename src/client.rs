use crate::error::{OpenConnectError, Result};
use crate::options::{
    AuthField, AuthFieldChoice, AuthFieldType, AuthForm, AuthResponse, BrowserAuthRequest,
    ClientOptions, ClientStatus, Flavor, PACKET_HEADROOM, PACKET_REAR_HEADROOM,
    PendingAuthChallenge, TunnelConfigReason, TunnelConfiguration, TunnelConfigurationEvent,
};
use crate::tls::{OpenConnectTlsConnector, PeerFingerprint, TlsConnectorConfig};
use crate::token::SoftwareTokenGenerator;
use parking_lot::Mutex;
use regex::Regex;
use sing::{CancelToken, Dialer, Logger, NopLogger, PacketBuf, Socksaddr, SystemDialer};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use url::Url;

struct PendingChallengeSlot {
    challenge: PendingAuthChallenge,
    responder: oneshot::Sender<Result<AuthResponse>>,
}

struct SharedState {
    options: Arc<ClientOptions>,
    server_host: String,
    server_port: u16,
    url_path: String,
    state_label: Mutex<String>,
    ready: AtomicBool,
    suspended: AtomicBool,
    generation: AtomicU64,
    next_challenge_id: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,

    pending_slot: Mutex<Option<PendingChallengeSlot>>,
    cached_password: Mutex<Option<String>>,
    challenge_tx: watch::Sender<Option<PendingAuthChallenge>>,
    transport_tx: watch::Sender<String>,
    cipher_suite: Mutex<String>,
    compression: Mutex<String>,
    latest_config: Mutex<Option<TunnelConfigurationEvent>>,
    config_tx: broadcast::Sender<TunnelConfigurationEvent>,

    ready_notify: Notify,
    wake_notify: Notify,
    restart_notify: Notify,
    logger: Arc<dyn Logger>,
}

pub struct SessionContext<'a> {
    pub cancel: CancelToken,
    pub options: Arc<ClientOptions>,
    pub dialer: Arc<dyn Dialer>,
    pub tls_connector: Arc<OpenConnectTlsConnector>,
    pub destination: Socksaddr,
    pub server_host: String,
    pub server_port: u16,
    pub url_path: String,
    pub cookies: HashMap<String, String>,
    pub token_gen: Option<SoftwareTokenGenerator>,
    pub outbound_rx: &'a mut mpsc::Receiver<PacketBuf>,
    pub inbound_tx: &'a mpsc::Sender<PacketBuf>,
    shared: &'a Arc<SharedState>,
    auto_submitted_forms: HashMap<String, usize>,
}

impl<'a> SessionContext<'a> {
    pub fn host_header(&self) -> String {
        if self.server_port == 443 {
            self.server_host.clone()
        } else {
            format!("{}:{}", self.server_host, self.server_port)
        }
    }

    pub fn set_state(&self, state: impl Into<String>) {
        *self.shared.state_label.lock() = state.into();
    }

    pub fn mark_ready(&self, is_ready: bool) {
        self.shared.ready.store(is_ready, Ordering::Release);
        if is_ready {
            *self.shared.state_label.lock() = "connected".to_string();
            self.shared.ready_notify.notify_waiters();
        }
    }

    pub fn publish_configuration(
        &self,
        mut config: TunnelConfiguration,
        active_transport: &str,
        cipher_suite: &str,
        compression: &str,
    ) {
        if self.options.requested_mtu >= 576 {
            config.mtu = self.options.requested_mtu;
        } else if config.mtu == 0 {
            config.mtu = 1400;
        }
        if config.remote_address.is_none()
            && let Ok(ip) = self.server_host.parse::<IpAddr>()
        {
            config.remote_address = Some(ip);
        }
        config.finalize_addresses_and_routes();

        let prev_gen = self.shared.generation.fetch_add(1, Ordering::AcqRel);
        let generation = prev_gen + 1;
        let reason = if prev_gen == 0 {
            TunnelConfigReason::Initial
        } else {
            TunnelConfigReason::Reestablishment
        };

        *self.shared.cipher_suite.lock() = cipher_suite.to_string();
        *self.shared.compression.lock() = compression.to_string();
        let _ = self.shared.transport_tx.send(active_transport.to_string());

        let event = TunnelConfigurationEvent {
            generation,
            reason,
            config,
            active_transport: active_transport.to_string(),
            cipher_suite: cipher_suite.to_string(),
            compression: compression.to_string(),
        };
        *self.shared.latest_config.lock() = Some(event.clone());
        let _ = self.shared.config_tx.send(event);
    }

    pub fn update_active_transport(&self, active_transport: &str, cipher_suite: Option<&str>) {
        if let Some(cs) = cipher_suite {
            *self.shared.cipher_suite.lock() = cs.to_string();
        }
        let _ = self.shared.transport_tx.send(active_transport.to_string());
    }

    pub fn record_rx(&self, bytes: usize) {
        self.shared.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.shared.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tx(&self, bytes: usize) {
        self.shared.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.shared.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn cached_password(&self) -> Option<String> {
        self.shared
            .cached_password
            .lock()
            .clone()
            .filter(|s| !s.is_empty())
    }

    pub fn set_cached_password(&self, password: impl Into<String>) {
        let pw = password.into();
        if !pw.is_empty() {
            *self.shared.cached_password.lock() = Some(pw);
        }
    }

    pub fn clear_cached_password(&self) {
        *self.shared.cached_password.lock() = None;
    }

    pub async fn deliver_inbound(&self, payload: &[u8]) -> Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        self.record_rx(payload.len());
        let pkt = PacketBuf::from_slice_with_headroom(
            PACKET_HEADROOM,
            payload,
            PACKET_REAR_HEADROOM,
        );
        self.inbound_tx
            .send(pkt)
            .await
            .map_err(|_| OpenConnectError::SessionClosed("inbound queue closed".to_string()))
    }

    /// Attempts to satisfy `form` automatically using configured credentials, `form_entries`,
    /// or `SoftwareTokenGenerator`; if interactive input or browser SSO is required, publishes a
    /// `PendingAuthChallenge` and awaits `complete_auth_challenge` / `cancel_auth_challenge`.
    pub async fn resolve_challenge(
        &mut self,
        form: Option<AuthForm>,
        browser: Option<BrowserAuthRequest>,
        banner: &str,
        message: &str,
        error_text: &str,
    ) -> Result<AuthResponse> {
        if browser.is_none()
            && let Some(ref auth_form) = form
            && let Some(auto_values) = self.try_auto_fill_form(auth_form, message, error_text)?
        {
            return Ok(AuthResponse {
                form_values: auto_values,
                ..Default::default()
            });
        }

        let cid = self.shared.next_challenge_id.fetch_add(1, Ordering::AcqRel) + 1;
        let id_str = format!("oc-challenge-{cid}");
        let sso_url = browser.as_ref().map(|b| b.url.clone());
        let sso_cookie = browser
            .as_ref()
            .and_then(|b| b.cookie_names.first().cloned());

        let pending = PendingAuthChallenge {
            challenge_id: cid,
            id: id_str.clone(),
            flavor: self.options.flavor,
            server: self.host_header(),
            banner: banner.to_string(),
            message: message.to_string(),
            error: error_text.to_string(),
            form,
            browser,
            sso_login_url: sso_url,
            sso_token_cookie_name: sso_cookie,
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut slot = self.shared.pending_slot.lock();
            *slot = Some(PendingChallengeSlot {
                challenge: pending.clone(),
                responder: tx,
            });
            *self.shared.state_label.lock() = "auth_pending".to_string();
            let _ = self.shared.challenge_tx.send(Some(pending));
        }

        let timeout_dur = if self.options.auth_challenge_timeout.is_zero() {
            Duration::from_secs(180)
        } else {
            self.options.auth_challenge_timeout
        };

        let wait_res = tokio::select! {
            _ = self.cancel.cancelled() => {
                Err(OpenConnectError::AuthCancelled)
            }
            res = tokio::time::timeout(timeout_dur, rx) => {
                match res {
                    Ok(Ok(inner)) => inner,
                    Ok(Err(_)) => Err(OpenConnectError::AuthCancelled),
                    Err(_) => Err(OpenConnectError::AuthChallengeTimeout),
                }
            }
        };

        {
            let mut slot = self.shared.pending_slot.lock();
            if slot.as_ref().is_some_and(|s| s.challenge.challenge_id == cid) {
                *slot = None;
                let _ = self.shared.challenge_tx.send(None);
            }
        }
        if let Ok(ref resp) = wait_res {
            for key in ["password", "credential", "passwd"] {
                if let Some(pw) = resp.form_values.get(key)
                    && !pw.is_empty()
                {
                    self.set_cached_password(pw.clone());
                    break;
                }
            }
        }
        wait_res
    }

    fn try_auto_fill_form(
        &mut self,
        form: &AuthForm,
        message: &str,
        error_text: &str,
    ) -> Result<Option<HashMap<String, String>>> {
        let form_key = format!("{}:{}", form.id, form.action);
        let attempts = self.auto_submitted_forms.get(&form_key).copied().unwrap_or(0);
        if !error_text.trim().is_empty() && attempts >= 1 {
            // Do not loop infinitely with static credentials if the server returned an error;
            // allow a 2nd attempt only if software token can generate a fresh / next tokencode.
            let can_retry_token = self
                .token_gen
                .as_ref()
                .is_some_and(|tg| tg.can_generate(message));
            if !can_retry_token || attempts >= 2 {
                return Ok(None);
            }
        }
        if attempts >= 2 {
            return Ok(None);
        }

        let mut values = HashMap::new();
        let mut password_index = 0usize;
        let mut missing_required = false;

        for field in &form.fields {
            if field.field_type == AuthFieldType::Hidden {
                values.insert(field.name.clone(), field.value.clone());
                continue;
            }

            // 1. Check explicit `form_entries`
            if let Some(entry) = self.options.form_entries.iter().find(|e| {
                (e.form_id.is_empty() || e.form_id == form.id)
                    && (e.name == field.name || (!e.submission_key.is_empty() && e.submission_key == field.name))
            }) {
                values.insert(field.name.clone(), entry.value.clone());
                continue;
            }

            let lname = field.name.to_ascii_lowercase();
            let llabel = field.label.to_ascii_lowercase();

            match field.field_type {
                AuthFieldType::Select => {
                    if !self.options.auth_group.is_empty()
                        && (form.auth_group_field.as_deref() == Some(field.name.as_str())
                            || lname.contains("group")
                            || lname.contains("realm"))
                    {
                        if let Some(choice) = field.choices.iter().find(|c| {
                            c.value.eq_ignore_ascii_case(&self.options.auth_group)
                                || c.label.eq_ignore_ascii_case(&self.options.auth_group)
                        }) {
                            values.insert(field.name.clone(), choice.value.clone());
                        } else {
                            values.insert(field.name.clone(), self.options.auth_group.clone());
                        }
                    } else if !field.value.is_empty() {
                        values.insert(field.name.clone(), field.value.clone());
                    } else if let Some(first) = field.choices.first() {
                        values.insert(field.name.clone(), first.value.clone());
                    } else {
                        missing_required = true;
                    }
                }
                AuthFieldType::Text => {
                    let is_otp = is_otp_field(&lname, &llabel, message);
                    if is_otp {
                        if let Some(ref mut tg) = self.token_gen
                            && tg.can_generate(message)
                        {
                            values.insert(field.name.clone(), tg.generate(message)?);
                        } else if !self.options.secondary_password.is_empty() {
                            values.insert(field.name.clone(), self.options.secondary_password.clone());
                        } else {
                            missing_required = true;
                        }
                    } else if lname.contains("user")
                        || lname == "uname"
                        || llabel.contains("user")
                        || lname == "username"
                    {
                        if !self.options.username.is_empty() {
                            values.insert(field.name.clone(), self.options.username.clone());
                        } else {
                            missing_required = true;
                        }
                    } else if !field.value.is_empty() {
                        values.insert(field.name.clone(), field.value.clone());
                    } else {
                        missing_required = true;
                    }
                }
                AuthFieldType::Password => {
                    let is_otp = is_otp_field(&lname, &llabel, message) || password_index >= 1;
                    password_index += 1;
                    let primary_pw = self.cached_password();
                    if is_otp {
                        if let Some(ref mut tg) = self.token_gen
                            && tg.can_generate(message)
                        {
                            values.insert(field.name.clone(), tg.generate(message)?);
                        } else if !self.options.secondary_password.is_empty() {
                            values.insert(field.name.clone(), self.options.secondary_password.clone());
                        } else if password_index == 1
                            && let Some(pw) = primary_pw
                        {
                            values.insert(field.name.clone(), pw);
                        } else {
                            missing_required = true;
                        }
                    } else if let Some(pw) = primary_pw {
                        values.insert(field.name.clone(), pw);
                    } else {
                        missing_required = true;
                    }
                }
                AuthFieldType::Hidden => unreachable!(),
            }
        }

        if missing_required {
            return Ok(None);
        }
        *self.auto_submitted_forms.entry(form_key).or_insert(0) += 1;
        Ok(Some(values))
    }
}

fn is_otp_field(lname: &str, llabel: &str, message: &str) -> bool {
    let lmsg = message.to_ascii_lowercase();
    lname.contains("otp")
        || lname.contains("token")
        || lname.contains("code")
        || lname.contains("secondary")
        || lname.contains("challenge")
        || llabel.contains("otp")
        || llabel.contains("token")
        || llabel.contains("verification")
        || llabel.contains("passcode")
        || llabel.contains("two-factor")
        || llabel.contains("2fa")
        || lmsg.contains("tokencode")
        || lmsg.contains("one-time")
        || lmsg.contains("verification code")
}

/// Parses an HTML `<form>` (AnyConnect fallback, F5 `/my.policy`, Juniper `dana-na`, Fortinet) into `AuthForm`.
pub fn parse_html_auth_form(html: &str, default_action: &str) -> Option<AuthForm> {
    let form_re = Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").ok()?;
    let attr_re = Regex::new(r#"([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).ok()?;
    let input_re = Regex::new(r"(?is)<input\b([^>]*)/?>").ok()?;
    let select_re = Regex::new(r"(?is)<select\b([^>]*)>(.*?)</select>").ok()?;
    let option_re = Regex::new(r"(?is)<option\b([^>]*)>(.*?)</option>").ok()?;

    let caps = form_re.captures(html)?;
    let form_attrs = parse_html_attrs(&attr_re, caps.get(1).map_or("", |m| m.as_str()));
    let inner = caps.get(2).map_or("", |m| m.as_str());

    let id = form_attrs
        .get("id")
        .or_else(|| form_attrs.get("name"))
        .cloned()
        .unwrap_or_else(|| "html_login".to_string());
    let action = form_attrs
        .get("action")
        .cloned()
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| default_action.to_string());
    let method = form_attrs
        .get("method")
        .map(|m| m.to_ascii_uppercase())
        .unwrap_or_else(|| "POST".to_string());

    let mut fields = Vec::new();
    let mut auth_group_field = None;

    for sel_cap in select_re.captures_iter(inner) {
        let sattrs = parse_html_attrs(&attr_re, sel_cap.get(1).map_or("", |m| m.as_str()));
        let Some(name) = sattrs.get("name").cloned().filter(|s| !s.is_empty()) else {
            continue;
        };
        let mut choices = Vec::new();
        let mut selected_val = String::new();
        for opt_cap in option_re.captures_iter(sel_cap.get(2).map_or("", |m| m.as_str())) {
            let oattrs_str = opt_cap.get(1).map_or("", |m| m.as_str());
            let oattrs = parse_html_attrs(&attr_re, oattrs_str);
            let label = strip_html_tags(opt_cap.get(2).map_or("", |m| m.as_str()));
            let val = oattrs.get("value").cloned().unwrap_or_else(|| label.clone());
            if oattrs_str.to_ascii_lowercase().contains("selected") {
                selected_val = val.clone();
            }
            choices.push(AuthFieldChoice { value: val, label });
        }
        if selected_val.is_empty()
            && let Some(first) = choices.first()
        {
            selected_val = first.value.clone();
        }
        if name.to_ascii_lowercase().contains("group") || name.to_ascii_lowercase().contains("realm") {
            auth_group_field = Some(name.clone());
        }
        fields.push(AuthField {
            label: name.clone(),
            name,
            field_type: AuthFieldType::Select,
            value: selected_val,
            choices,
        });
    }

    for inp_cap in input_re.captures_iter(inner) {
        let iattrs = parse_html_attrs(&attr_re, inp_cap.get(1).map_or("", |m| m.as_str()));
        let itype = iattrs
            .get("type")
            .map(|t| t.to_ascii_lowercase())
            .unwrap_or_else(|| "text".to_string());
        if matches!(itype.as_str(), "submit" | "button" | "image" | "reset") {
            continue;
        }
        let Some(name) = iattrs.get("name").cloned().filter(|s| !s.is_empty()) else {
            continue;
        };
        let val = iattrs.get("value").cloned().unwrap_or_default();
        let field_type = match itype.as_str() {
            "password" => AuthFieldType::Password,
            "hidden" => AuthFieldType::Hidden,
            _ => AuthFieldType::Text,
        };
        let label = iattrs
            .get("placeholder")
            .or_else(|| iattrs.get("aria-label"))
            .cloned()
            .unwrap_or_else(|| name.clone());
        fields.push(AuthField {
            name,
            label,
            field_type,
            value: val,
            choices: Vec::new(),
        });
    }

    if fields.is_empty() {
        return None;
    }

    Some(AuthForm {
        id,
        title: "VPN Authentication".to_string(),
        message: String::new(),
        error: String::new(),
        action,
        method,
        auth_group_field,
        fields,
    })
}

fn parse_html_attrs(attr_re: &Regex, raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for cap in attr_re.captures_iter(raw) {
        let key = cap[1].to_ascii_lowercase();
        let val = cap
            .get(2)
            .or_else(|| cap.get(3))
            .or_else(|| cap.get(4))
            .map_or("", |m| m.as_str())
            .to_string();
        map.insert(key, html_unescape(&val));
    }
    map
}

fn strip_html_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    html_unescape(out.trim())
}

pub fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
}

pub fn form_urlencoded(pairs: &[(String, String)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub struct Client {
    shared: Arc<SharedState>,
    dialer: Arc<dyn Dialer>,
    tls_connector: Arc<OpenConnectTlsConnector>,
    destination: Socksaddr,
    cancel: CancelToken,
    outbound_tx: mpsc::Sender<PacketBuf>,
    outbound_rx_holder: Mutex<Option<mpsc::Receiver<PacketBuf>>>,
    inbound_tx: mpsc::Sender<PacketBuf>,
    inbound_rx: tokio::sync::Mutex<mpsc::Receiver<PacketBuf>>,
    supervisor_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Client {
    pub fn new(mut options: ClientOptions) -> Result<Self> {
        let (server_host, server_port, parsed_path) = parse_server_endpoint(
            &options.server,
            options.server_port,
            &options.url_path,
        )?;
        options.server = server_host.clone();
        options.server_port = server_port;
        if options.url_path.is_empty() {
            options.url_path = parsed_path.clone();
        }
        if options.server_name.is_empty() {
            options.server_name = server_host.clone();
        }

        let mut fingerprints = Vec::with_capacity(options.pinned_sha256_fingerprints.len());
        for raw_fp in &options.pinned_sha256_fingerprints {
            fingerprints.push(PeerFingerprint::parse(raw_fp)?);
        }

        let tls_connector = OpenConnectTlsConnector::new(TlsConnectorConfig {
            server_name: options.server_name.clone(),
            insecure: options.insecure,
            allow_insecure_crypto: options.allow_insecure_crypto,
            ca_pem: options.ca_pem.clone(),
            client_cert_pem: options.client_cert_pem.clone(),
            client_key_pem: options.client_key_pem.clone(),
            fingerprints,
            handshake_timeout: Duration::from_secs(15),
        })?;

        let dialer: Arc<dyn Dialer> = options
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));
        let logger: Arc<dyn Logger> = options
            .logger
            .clone()
            .unwrap_or_else(|| Arc::new(NopLogger));

        let destination = Socksaddr::parse(&format!("{server_host}:{server_port}"));

        let (challenge_tx, _) = watch::channel(None);
        let (transport_tx, _) = watch::channel("none".to_string());
        let (config_tx, _) = broadcast::channel(32);
        let (outbound_tx, outbound_rx) = mpsc::channel(1024);
        let (inbound_tx, inbound_rx) = mpsc::channel(1024);

        let initial_cached_pw = (!options.password.is_empty()).then(|| options.password.clone());
        let shared = Arc::new(SharedState {
            options: Arc::new(options),
            server_host,
            server_port,
            url_path: parsed_path,
            state_label: Mutex::new("idle".to_string()),
            ready: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            next_challenge_id: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            pending_slot: Mutex::new(None),
            cached_password: Mutex::new(initial_cached_pw),
            challenge_tx,
            transport_tx,
            cipher_suite: Mutex::new(String::new()),
            compression: Mutex::new("none".to_string()),
            latest_config: Mutex::new(None),
            config_tx,
            ready_notify: Notify::new(),
            wake_notify: Notify::new(),
            restart_notify: Notify::new(),
            logger,
        });

        Ok(Self {
            shared,
            dialer,
            tls_connector,
            destination,
            cancel: CancelToken::new(),
            outbound_tx,
            outbound_rx_holder: Mutex::new(Some(outbound_rx)),
            inbound_tx,
            inbound_rx: tokio::sync::Mutex::new(inbound_rx),
            supervisor_handle: Mutex::new(None),
        })
    }

    pub fn start(&self) -> Result<()> {
        let mut handle_guard = self.supervisor_handle.lock();
        if handle_guard.is_some() {
            return Ok(());
        }
        let mut outbound_rx = self.outbound_rx_holder.lock().take().ok_or_else(|| {
            OpenConnectError::SessionClosed("client cannot be started twice".to_string())
        })?;
        let inbound_tx = self.inbound_tx.clone();
        let shared = self.shared.clone();
        let dialer = self.dialer.clone();
        let tls_connector = self.tls_connector.clone();
        let destination = self.destination.clone();
        let cancel = self.cancel.clone();

        *shared.state_label.lock() = "connecting".to_string();

        let jh = tokio::spawn(async move {
            run_supervisor_loop(
                cancel,
                shared,
                dialer,
                tls_connector,
                destination,
                &mut outbound_rx,
                &inbound_tx,
            )
            .await;
        });
        *handle_guard = Some(jh);
        Ok(())
    }

    pub async fn close(&self) {
        self.cancel.cancel();
        self.shared.ready.store(false, Ordering::Release);
        *self.shared.state_label.lock() = "closed".to_string();
        if let Some(slot) = self.shared.pending_slot.lock().take() {
            let _ = slot.responder.send(Err(OpenConnectError::AuthCancelled));
            let _ = self.shared.challenge_tx.send(None);
        }
        let handle = self.supervisor_handle.lock().take();
        if let Some(jh) = handle {
            let _ = jh.await;
        }
    }

    pub fn ready(&self) -> bool {
        self.shared.ready.load(Ordering::Acquire) && !self.cancel.is_cancelled()
    }

    pub async fn wait_ready(&self, cancel: &CancelToken) -> Result<()> {
        loop {
            if self.cancel.is_cancelled() {
                return Err(OpenConnectError::SessionClosed("client closed".to_string()));
            }
            if self.ready() {
                return Ok(());
            }
            let notified = self.shared.ready_notify.notified();
            if self.ready() {
                return Ok(());
            }
            tokio::select! {
                _ = cancel.cancelled() => {
                    return Err(OpenConnectError::SessionClosed("wait_ready cancelled".to_string()));
                }
                _ = self.cancel.cancelled() => {
                    return Err(OpenConnectError::SessionClosed("client closed".to_string()));
                }
                _ = notified => {}
            }
        }
    }

    pub fn suspend(&self) {
        self.shared.suspended.store(true, Ordering::Release);
        self.shared.restart_notify.notify_waiters();
    }

    pub fn resume(&self) {
        if self.shared.suspended.swap(false, Ordering::AcqRel) {
            self.shared.wake_notify.notify_waiters();
        }
    }

    pub fn restart_session(&self) {
        self.shared.restart_notify.notify_waiters();
    }

    pub async fn read_packet(&self, cancel: &CancelToken) -> Result<PacketBuf> {
        let mut rx = self.inbound_rx.lock().await;
        tokio::select! {
            _ = cancel.cancelled() => {
                Err(OpenConnectError::SessionClosed("read_packet cancelled".to_string()))
            }
            _ = self.cancel.cancelled() => {
                Err(OpenConnectError::SessionClosed("client closed".to_string()))
            }
            pkt_opt = rx.recv() => {
                pkt_opt.ok_or_else(|| OpenConnectError::SessionClosed("inbound channel closed".to_string()))
            }
        }
    }

    pub async fn read_packets(&self, cancel: &CancelToken, max_batch: usize) -> Result<Vec<PacketBuf>> {
        let first = self.read_packet(cancel).await?;
        let mut batch = Vec::with_capacity(max_batch.clamp(1, 64));
        batch.push(first);
        let mut rx = self.inbound_rx.lock().await;
        while batch.len() < max_batch {
            match rx.try_recv() {
                Ok(p) => batch.push(p),
                Err(_) => break,
            }
        }
        Ok(batch)
    }

    pub async fn write_packet(&self, packet: PacketBuf) -> Result<()> {
        if !self.ready() {
            return Err(OpenConnectError::DataChannelNotReady);
        }
        self.outbound_tx
            .send(packet)
            .await
            .map_err(|_| OpenConnectError::SessionClosed("outbound channel closed".to_string()))
    }

    pub fn try_write_packet(&self, packet: PacketBuf) -> Result<()> {
        if !self.ready() {
            return Err(OpenConnectError::DataChannelNotReady);
        }
        self.outbound_tx
            .try_send(packet)
            .map_err(|_| OpenConnectError::DataChannelNotReady)
    }

    pub fn pending_auth_challenge(&self) -> Option<PendingAuthChallenge> {
        self.shared
            .pending_slot
            .lock()
            .as_ref()
            .map(|s| s.challenge.clone())
    }

    pub fn complete_auth_challenge(
        &self,
        challenge_id: &str,
        response: AuthResponse,
    ) -> Result<()> {
        let mut guard = self.shared.pending_slot.lock();
        let matches = guard.as_ref().is_some_and(|s| {
            s.challenge.id == challenge_id
                || s.challenge.challenge_id.to_string() == challenge_id
        });
        if !matches {
            return Err(OpenConnectError::AuthFailed(format!(
                "no active auth challenge matching {challenge_id}"
            )));
        }
        let slot = guard.take().unwrap();
        let _ = self.shared.challenge_tx.send(None);
        let _ = slot.responder.send(Ok(response));
        Ok(())
    }

    pub fn cancel_auth_challenge(&self, challenge_id: &str) -> Result<()> {
        let mut guard = self.shared.pending_slot.lock();
        let matches = guard.as_ref().is_some_and(|s| {
            challenge_id.is_empty()
                || s.challenge.id == challenge_id
                || s.challenge.challenge_id.to_string() == challenge_id
        });
        if !matches {
            return Err(OpenConnectError::AuthFailed(format!(
                "no active auth challenge matching {challenge_id}"
            )));
        }
        let slot = guard.take().unwrap();
        let _ = self.shared.challenge_tx.send(None);
        let _ = slot.responder.send(Err(OpenConnectError::AuthCancelled));
        Ok(())
    }

    pub fn subscribe_auth_challenge(&self) -> watch::Receiver<Option<PendingAuthChallenge>> {
        self.shared.challenge_tx.subscribe()
    }

    pub fn active_transport(&self) -> String {
        self.shared.transport_tx.borrow().clone()
    }

    pub fn subscribe_active_transport(&self) -> watch::Receiver<String> {
        self.shared.transport_tx.subscribe()
    }

    pub fn latest_configuration(&self) -> Option<TunnelConfigurationEvent> {
        self.shared.latest_config.lock().clone()
    }

    pub fn subscribe_configuration(&self) -> broadcast::Receiver<TunnelConfigurationEvent> {
        self.shared.config_tx.subscribe()
    }

    pub fn status(&self) -> ClientStatus {
        ClientStatus {
            state: self.shared.state_label.lock().clone(),
            flavor: self.shared.options.flavor,
            server: format!("{}:{}", self.shared.server_host, self.shared.server_port),
            active_transport: self.shared.transport_tx.borrow().clone(),
            cipher_suite: self.shared.cipher_suite.lock().clone(),
            compression: self.shared.compression.lock().clone(),
            generation: self.shared.generation.load(Ordering::Acquire),
            tx_packets: self.shared.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.shared.rx_packets.load(Ordering::Relaxed),
            tx_bytes: self.shared.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.shared.rx_bytes.load(Ordering::Relaxed),
            pending_challenge: self.pending_auth_challenge(),
        }
    }
}

async fn run_supervisor_loop(
    cancel: CancelToken,
    shared: Arc<SharedState>,
    dialer: Arc<dyn Dialer>,
    tls_connector: Arc<OpenConnectTlsConnector>,
    destination: Socksaddr,
    outbound_rx: &mut mpsc::Receiver<PacketBuf>,
    inbound_tx: &mpsc::Sender<PacketBuf>,
) {
    let mut retries = 0u32;
    let mut delay = shared
        .options
        .reconnect
        .initial_delay
        .max(Duration::from_millis(100));
    let max_delay = shared
        .options
        .reconnect
        .max_delay
        .max(delay);

    let mut persisted_cookies = shared.options.cookies.clone();

    while !cancel.is_cancelled() {
        while shared.suspended.load(Ordering::Acquire) {
            shared.ready.store(false, Ordering::Release);
            *shared.state_label.lock() = "suspended".to_string();
            let wake = shared.wake_notify.notified();
            if !shared.suspended.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = wake => {}
            }
        }

        let session_cancel = cancel.child();
        let restart_notified = shared.restart_notify.notified();
        let token_gen = SoftwareTokenGenerator::new(
            shared.options.token_mode,
            shared.options.token_secret.clone(),
            shared.options.token_pin.clone(),
            shared.options.hotp_counter,
        )
        .map(|tg| {
            tg.with_unlock(
                shared.options.token_password.clone(),
                shared.options.token_device_id.clone(),
            )
        });

        let mut ctx = SessionContext {
            cancel: session_cancel.clone(),
            options: shared.options.clone(),
            dialer: dialer.clone(),
            tls_connector: tls_connector.clone(),
            destination: destination.clone(),
            server_host: shared.server_host.clone(),
            server_port: shared.server_port,
            url_path: shared.url_path.clone(),
            cookies: persisted_cookies.clone(),
            token_gen,
            outbound_rx,
            inbound_tx,
            shared: &shared,
            auto_submitted_forms: HashMap::new(),
        };

        ctx.set_state("connecting");
        let gen_before = shared.generation.load(Ordering::Acquire);

        let res = tokio::select! {
            _ = cancel.cancelled() => break,
            _ = restart_notified => {
                session_cancel.cancel();
                Ok(())
            }
            r = dispatch_flavor_session(&mut ctx) => r,
        };

        persisted_cookies = ctx.cookies;
        shared.ready.store(false, Ordering::Release);
        let _ = shared.transport_tx.send("none".to_string());

        if cancel.is_cancelled() {
            break;
        }
        if shared.generation.load(Ordering::Acquire) > gen_before {
            retries = 0;
            delay = shared
                .options
                .reconnect
                .initial_delay
                .max(Duration::from_millis(100));
        }

        match res {
            Ok(()) => {
                if !shared.options.reconnect.enabled {
                    *shared.state_label.lock() = "disconnected".to_string();
                    break;
                }
            }
            Err(err) => {
                if matches!(
                    err,
                    OpenConnectError::RetryableAuth {
                        clear_password_cache: true,
                        ..
                    }
                ) {
                    *shared.cached_password.lock() = None;
                }
                shared.logger.warn(&format!("openconnect session ended: {err}"));
                if err.is_permanent() || !shared.options.reconnect.enabled {
                    *shared.state_label.lock() = format!("error: {err}");
                    shared.ready_notify.notify_waiters();
                    break;
                }
                retries = retries.saturating_add(1);
                if shared.options.reconnect.max_retries > 0
                    && retries > shared.options.reconnect.max_retries
                {
                    *shared.state_label.lock() = format!("error: {err}");
                    shared.ready_notify.notify_waiters();
                    break;
                }
            }
        }

        *shared.state_label.lock() = "reconnecting".to_string();
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = shared.restart_notify.notified() => {}
            _ = tokio::time::sleep(delay) => {}
        }
        delay = (delay * 2).min(max_delay);
    }
}

async fn dispatch_flavor_session(ctx: &mut SessionContext<'_>) -> Result<()> {
    match ctx.options.flavor {
        Flavor::AnyConnect => crate::anyconnect::run_anyconnect_session(ctx).await,
        Flavor::GlobalProtect => crate::gp::run_gp_session(ctx).await,
        Flavor::Fortinet => crate::fortinet::run_fortinet_session(ctx).await,
        Flavor::F5 => crate::f5::run_f5_session(ctx).await,
        Flavor::Pulse => crate::pulse::run_pulse_session(ctx).await,
        Flavor::JuniperNc => crate::nc::run_nc_session(ctx).await,
    }
}

fn parse_server_endpoint(
    raw_server: &str,
    default_port: u16,
    explicit_path: &str,
) -> Result<(String, u16, String)> {
    let trimmed = raw_server.trim();
    if trimmed.is_empty() {
        return Err(OpenConnectError::InvalidConfig(
            "server host must not be empty".to_string(),
        ));
    }
    let url_str = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&url_str)
        .map_err(|e| OpenConnectError::InvalidConfig(format!("invalid server URL {trimmed}: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| OpenConnectError::InvalidConfig("missing server hostname".to_string()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = parsed
        .port()
        .unwrap_or(if default_port == 0 { 443 } else { default_port });
    let path = if !explicit_path.is_empty() {
        explicit_path.to_string()
    } else if parsed.path() != "/" {
        parsed.path().to_string()
    } else {
        String::new()
    };
    Ok((host, port, path))
}
