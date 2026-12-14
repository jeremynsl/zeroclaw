use anyhow::{Context, Result};
use async_trait::async_trait;
use nostr_sdk::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, oneshot};
use zeroclaw_api::channel::{
    ApprovalSource, AttributedApprovalResponse, Channel, ChannelApprovalRequest,
    ChannelApprovalResponse, ChannelMessage, SendMessage,
};
use zeroclaw_runtime::i18n::{get_required_cli_string, get_required_cli_string_with_args};

use crate::util::{
    APPROVAL_REPLY_ALWAYS, APPROVAL_REPLY_APPROVE, APPROVAL_REPLY_DENY, PendingApprovalGuard,
    PendingApprovalResolution,
};

/// Protocol used by a sender, tracked so replies use the same protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NostrProtocol {
    Nip04,
    Nip17,
}

/// NIP-59 lets a gift wrap's `created_at` sit up to two days before the real
/// send time, so a relay query by wrap time must look back that far.
const GIFT_WRAP_BACKDATE_SECS: u64 = 2 * 24 * 60 * 60;
/// Slack on top of the backdate window for clock skew between peers.
const CATCH_UP_MARGIN_SECS: u64 = 60 * 60;
const CATCH_UP_LOOKBACK_SECS: u64 = GIFT_WRAP_BACKDATE_SECS + CATCH_UP_MARGIN_SECS;

/// Largest JSON-escaped content, in bytes, of one outgoing DM part. A NIP-17
/// gift wrap of a rumor holding this much content serializes to under
/// 64 KiB, the event size limit of common relays. NIP-04 parts use the same
/// bound.
const MAX_DM_PART_JSON_BYTES: usize = 28_000;

/// Most parts one reply may be split into. Part `i` is dated `i` seconds
/// after the first, and relays reject events dated far in the future
/// (900 s on some), so the last part stays well inside that window.
const MAX_DM_PARTS: usize = 60;

/// Bytes `c` takes inside a JSON string, as serde_json escapes it.
fn json_escaped_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
        c if c < ' ' => 6,
        c => c.len_utf8(),
    }
}

/// Split `text` into consecutive slices whose JSON-escaped length is at most
/// `budget` bytes. A cut prefers a paragraph break, then a line break, then a
/// space in the latter half of the slice, else falls on the last whole char
/// that fits. Concatenating the slices yields `text`.
fn split_for_dm(text: &str, budget: usize) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let mut cost = 0;
        let mut hard = rest.len();
        for (i, c) in rest.char_indices() {
            cost += json_escaped_len(c);
            if cost > budget {
                hard = i;
                break;
            }
        }
        if hard == rest.len() {
            parts.push(rest);
            break;
        }
        if hard == 0 {
            // The budget is smaller than one char; emit the char to progress.
            hard = rest.chars().next().map_or(rest.len(), char::len_utf8);
        }
        let window = &rest[..hard];
        let cut = ["\n\n", "\n", " "]
            .iter()
            .find_map(|sep| {
                window
                    .rfind(sep)
                    .map(|i| i + sep.len())
                    .filter(|&i| i > window.len() / 2)
            })
            .unwrap_or(hard);
        parts.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    parts
}

/// Split a reply into DM parts, or refuse it before anything is sent when it
/// needs more than [`MAX_DM_PARTS`].
fn split_reply(text: &str) -> Result<Vec<&str>> {
    let parts = split_for_dm(text, MAX_DM_PART_JSON_BYTES);
    if parts.len() > MAX_DM_PARTS {
        anyhow::bail!(
            "Nostr reply needs {} parts, more than the {MAX_DM_PARTS} allowed; nothing was sent",
            parts.len()
        );
    }
    Ok(parts)
}

/// `created_at` of part `index`: the first at `now`, each later part one
/// second after the previous, so clients that sort DMs by timestamp show the
/// parts in order and after the message being answered.
fn part_created_at(now: u64, index: usize) -> u64 {
    now.saturating_add(index as u64)
}

/// Fail unless at least one relay accepted the event. nostr-sdk returns `Ok`
/// even when every relay rejected it.
fn require_accepted<T: std::fmt::Debug>(output: &Output<T>) -> Result<()> {
    if output.success.is_empty() {
        anyhow::bail!(
            "No relay accepted the event ({} rejected)",
            output.failed.len()
        );
    }
    Ok(())
}

/// How long the inbox relay list publisher waits for relays to connect.
const INBOX_RELAYS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Attempts to publish the inbox relay list to relays that have not yet
/// accepted it, and the pause between attempts.
const INBOX_RELAYS_ATTEMPTS: u32 = 10;
const INBOX_RELAYS_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// NIP-17 DM relay list (kind 10050): one `relay` tag per URL, empty content.
fn inbox_relays_event(relays: impl IntoIterator<Item = RelayUrl>) -> EventBuilder {
    EventBuilder::new(Kind::InboxRelays, "").tags(relays.into_iter().map(Tag::relay))
}

/// Publish the client's relays as its NIP-17 DM relay list, to all of them.
/// NIP-17 clients send DMs only to the relays in this list. Relays that do
/// not accept it are retried a bounded number of times, so one that is
/// down at start still gets the list; what remains is logged.
async fn publish_inbox_relays(client: &Client) {
    let relays: Vec<RelayUrl> = client.relays().await.into_keys().collect();
    if relays.is_empty() {
        return;
    }
    let event = match client
        .sign_event_builder(inbox_relays_event(relays.iter().cloned()))
        .await
    {
        Ok(event) => event,
        Err(e) => {
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({ "error": format!("{e:#}") })),
                "Failed to sign the Nostr DM relay list"
            );
            return;
        }
    };
    let mut pending: HashSet<RelayUrl> = relays.into_iter().collect();
    let mut last_error = None;
    for attempt in 1..=INBOX_RELAYS_ATTEMPTS {
        client
            .wait_for_connection(INBOX_RELAYS_CONNECT_TIMEOUT)
            .await;
        match client.send_event_to(pending.iter(), &event).await {
            Ok(output) => {
                for url in &output.success {
                    pending.remove(url);
                }
            }
            Err(e) => last_error = Some(format!("{e:#}")),
        }
        if pending.is_empty() {
            return;
        }
        if attempt < INBOX_RELAYS_ATTEMPTS {
            tokio::time::sleep(INBOX_RELAYS_RETRY_INTERVAL).await;
        }
    }
    let failed: Vec<String> = pending.iter().map(ToString::to_string).collect();
    ::zeroclaw_log::record!(
        WARN,
        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
            .with_outcome(::zeroclaw_log::EventOutcome::Failure)
            .with_attrs(::serde_json::json!({ "relays": failed, "error": last_error })),
        "Relays did not take the Nostr DM relay list"
    );
}

/// Send `parts` in order and stop at the first failure. Parts already
/// accepted are not resent. Returns each part's result in order.
async fn send_parts_in_order<'a, T, F, Fut>(parts: &[&'a str], mut send_part: F) -> Result<Vec<T>>
where
    F: FnMut(usize, &'a str) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let total = parts.len();
    let mut sent = Vec::with_capacity(total);
    for (index, part) in parts.iter().enumerate() {
        sent.push(send_part(index, part).await.with_context(|| {
            format!(
                "Nostr reply part {} of {total} not sent; earlier parts were sent",
                index + 1
            )
        })?);
    }
    Ok(sent)
}

/// How long a waiter whose deadline fired waits for a reply that claimed the
/// pending entry first. The reply sends right after claiming, so this only
/// covers the task-scheduling gap.
const APPROVAL_CLAIM_GRACE: Duration = Duration::from_secs(5);

/// Bound on sending the timed-out notice, so a stalled relay cannot hold up
/// the runtime's deny.
const APPROVAL_NOTICE_TIMEOUT: Duration = Duration::from_secs(10);

/// A bare `approve` or `deny` sent as a new message does not resolve a prompt
/// when an earlier prompt to the same requester ended unanswered (timed out,
/// withdrawn or failed to send) less than this long before the word reached
/// the bot, so a word typed for the ended prompt does not land on a prompt
/// sent soon after it.
const BARE_REPLY_AFTER_TIMEOUT: Duration = Duration::from_secs(30);

/// When each requester's latest prompt ended without an operator answer, by
/// requester hex. In memory only, like the prompts themselves.
type UnansweredEndings = std::sync::Mutex<HashMap<String, tokio::time::Instant>>;

/// Records the requester's prompt as ended unanswered when dropped, unless
/// disarmed: it covers a request withdrawn by dropping its future.
struct UnansweredMark<'a> {
    endings: &'a UnansweredEndings,
    requester: Option<&'a str>,
}

impl UnansweredMark<'_> {
    fn disarm(&mut self) {
        self.requester = None;
    }
}

impl Drop for UnansweredMark<'_> {
    fn drop(&mut self) {
        if let Some(requester) = self.requester.take() {
            record_unanswered_ending(self.endings, requester);
        }
    }
}

/// Record that a prompt to `requester` ended unanswered now.
fn record_unanswered_ending(endings: &UnansweredEndings, requester: &str) {
    let now = tokio::time::Instant::now();
    let mut endings = endings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Entries past the window can no longer block a reply, so pruning them
    // here keeps the map to requesters with a recent ending.
    endings.retain(|_, ended| now.saturating_duration_since(*ended) < BARE_REPLY_AFTER_TIMEOUT);
    endings.insert(requester.to_string(), now);
}

/// A tool approval prompt waiting for its requester's reply.
struct PendingNostrApproval {
    sender: oneshot::Sender<ChannelApprovalResponse>,
    /// Hex public key the prompt was sent to. Only it may answer.
    requester: String,
    /// Inner ids of the prompt's DM parts, so a reply tagging one of them
    /// answers this prompt.
    prompt_ids: Vec<String>,
    /// When the prompt's send completed; `None` while it is being sent.
    sent_at: Option<tokio::time::Instant>,
}

/// Pending prompts keyed by their approval number in decimal.
type PendingApprovals = Arc<tokio::sync::Mutex<HashMap<String, PendingNostrApproval>>>;

/// A DM shaped like an answer to an approval prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ApprovalReply {
    /// `<word> <number>`, e.g. `approve 12` or `approve #12`.
    Numbered {
        number: u64,
        response: ChannelApprovalResponse,
    },
    /// The word alone. See [`NostrChannel::answer_approval_reply`] for what it
    /// may resolve.
    Bare {
        word: &'static str,
        response: ChannelApprovalResponse,
    },
    /// `<word> <code>` in the six-character code format of earlier
    /// versions, delivered by catch-up after an upgrade. It resolves nothing
    /// and is answered rather than forwarded.
    LegacyCode { word: &'static str },
}

/// Parse an approval number: decimal digits without a leading zero,
/// optionally after one `#`. Numbers start at 1, so a leading zero only
/// appears in an old all-digit code such as `000001`.
fn parse_approval_number(word: &str) -> Option<u64> {
    let digits = word.strip_prefix('#').unwrap_or(word);
    if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Whether `word` has the shape of an earlier version's approval code: six
/// lowercase letters or digits, at least one a digit.
fn is_legacy_approval_code(word: &str) -> bool {
    word.len() == 6
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && word.bytes().any(|b| b.is_ascii_digit())
}

/// Parse a DM as an approval reply: `approve`, `deny` or `always`, optionally
/// followed by a number, case-insensitive. Words after the number are
/// ignored: the response type carries no reason. `None` means an ordinary
/// message.
fn parse_approval_reply(text: &str) -> Option<ApprovalReply> {
    let lower = text.trim().to_lowercase();
    let mut words = lower.split_whitespace();
    let (word, response) = match words.next()? {
        APPROVAL_REPLY_APPROVE => (APPROVAL_REPLY_APPROVE, ChannelApprovalResponse::Approve),
        APPROVAL_REPLY_DENY => (APPROVAL_REPLY_DENY, ChannelApprovalResponse::Deny),
        APPROVAL_REPLY_ALWAYS => (
            APPROVAL_REPLY_ALWAYS,
            ChannelApprovalResponse::AlwaysApprove,
        ),
        _ => return None,
    };
    match words.next() {
        None => Some(ApprovalReply::Bare { word, response }),
        Some(next) => {
            let number = next.trim_end_matches(|c: char| c.is_ascii_punctuation());
            match parse_approval_number(number) {
                Some(number) => Some(ApprovalReply::Numbered { number, response }),
                None => {
                    is_legacy_approval_code(number).then_some(ApprovalReply::LegacyCode { word })
                }
            }
        }
    }
}

/// Plain-text approval prompt: heading, batch position, tool, arguments
/// (which carry any delegate identity) and the numbered reply commands.
fn approval_prompt(number: u64, request: &ChannelApprovalRequest) -> String {
    let heading = get_required_cli_string("channel-approval-heading");
    let tool_label = get_required_cli_string("channel-approval-tool-label");
    let args_label = get_required_cli_string("channel-approval-args-label");
    let position = crate::util::approval_position_line(request.position_counter());
    let approve_command = format!("{APPROVAL_REPLY_APPROVE} {number}");
    let deny_command = format!("{APPROVAL_REPLY_DENY} {number}");
    let always_command = format!("{APPROVAL_REPLY_ALWAYS} {number}");
    let reply = get_required_cli_string_with_args(
        "channel-approval-reply-instruction-approve-deny",
        &[
            ("approve_command", approve_command.as_str()),
            ("deny_command", deny_command.as_str()),
            ("always_command", always_command.as_str()),
        ],
    );
    format!(
        "{heading}\n\n{position}{tool_label}: {}\n{args_label}: {}\n\n{reply}",
        request.tool_name, request.arguments_summary
    )
}

fn approval_notice(key: &str, number: u64) -> String {
    get_required_cli_string_with_args(key, &[("number", number.to_string().as_str())])
}

/// Confirmation sent once `response` resolved the prompt `number`.
fn approval_ack(response: &ChannelApprovalResponse, number: u64) -> String {
    let key = match response {
        ChannelApprovalResponse::Approve => "channel-nostr-approval-approved",
        ChannelApprovalResponse::AlwaysApprove => "channel-nostr-approval-always-approved",
        ChannelApprovalResponse::Deny | ChannelApprovalResponse::DenyWithEdit { .. } => {
            "channel-nostr-approval-denied"
        }
    };
    approval_notice(key, number)
}

/// Resolve the prompt `number` for `responder`. Only the prompt's requester
/// may resolve it; anyone else gets `Rejected` and the prompt stays pending.
async fn resolve_approval(
    pending: &tokio::sync::Mutex<HashMap<String, PendingNostrApproval>>,
    number: u64,
    responder: &str,
    response: ChannelApprovalResponse,
) -> PendingApprovalResolution {
    let key = number.to_string();
    let mut map = pending.lock().await;
    let Some(entry) = map.get(&key) else {
        return PendingApprovalResolution::NotFound;
    };
    if entry.requester != responder {
        return PendingApprovalResolution::Rejected;
    }
    let Some(entry) = map.remove(&key) else {
        return PendingApprovalResolution::NotFound;
    };
    drop(map);
    if entry.sender.send(response).is_ok() {
        PendingApprovalResolution::Resolved
    } else {
        PendingApprovalResolution::ReceiverClosed
    }
}

/// Whether a message carries any `e` tag, i.e. replies to some event.
fn is_reply(tags: &Tags) -> bool {
    tags.event_ids().next().is_some()
}

/// The event a message replies to, when it carries exactly one `e` tag.
/// With several (e.g. a thread root and a parent) the target is ambiguous,
/// so none is returned.
fn reply_targets(tags: &Tags) -> Vec<String> {
    let mut ids = tags.event_ids();
    match (ids.next(), ids.next()) {
        (Some(id), None) => vec![id.to_hex()],
        _ => Vec::new(),
    }
}

/// How an inbound DM reached the bot, which decides what a bare approval
/// word in it may resolve.
struct Arrival<'a> {
    /// Event ids it replies to (see [`reply_targets`]).
    reply_to: &'a [String],
    /// Whether it carries any `e` tag, i.e. answers some earlier event
    /// rather than being typed as a new message.
    is_reply: bool,
    /// Bot-local time the listener received it. The sender's `created_at`
    /// is not used: client clocks are often minutes off.
    received_at: tokio::time::Instant,
}

/// What became of an inbound DM.
#[derive(Debug, PartialEq, Eq)]
enum Routed {
    /// Queued for the agent.
    Dispatched,
    /// An approval reply, answered here with this text and not queued.
    Answered(String),
    /// The dispatch channel is closed.
    BusClosed,
}

/// Persisted inbox position for one Nostr channel alias.
///
/// Keys are inner message ids: the rumor id for NIP-17 and the event id for
/// NIP-04. One NIP-17 message can arrive in several gift wraps (one per relay
/// or per resend), each with its own wrap id, so the wrap id cannot dedupe.
///
/// The floor moves only once every relay has finished sending stored events,
/// and then trails the newest delivered message by the look-back window.
/// Relays return stored events newest first and senders' clocks drift, so a
/// message older than one already delivered is still admitted by its id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct InboxCursor {
    /// Messages with `created_at` (unix seconds) below this are not delivered.
    floor: u64,
    /// Newest delivered `created_at`, capped at the local clock when it was
    /// recorded, so a sender's fast clock cannot drag the floor forward.
    newest: u64,
    /// Delivered inner message id (hex) to its own `created_at`, all at or
    /// above `floor`.
    delivered: BTreeMap<String, u64>,
    /// Lowest tool approval number not yet handed out. Files written before
    /// approval numbers existed load with 0, read as 1.
    #[serde(default)]
    next_approval: u64,
    /// Whether every relay has finished sending stored events in this run.
    /// Until then the floor stays put. Not persisted.
    #[serde(skip)]
    caught_up: bool,
}

impl InboxCursor {
    /// Cursor for a first start: history before `start` is skipped.
    fn starting_at(start: u64) -> Self {
        Self {
            floor: start,
            newest: start,
            ..Self::default()
        }
    }

    /// Whether a message with this inner id and time should be delivered.
    fn admits(&self, id: &str, created_at: u64) -> bool {
        created_at >= self.floor && !self.delivered.contains_key(id)
    }

    /// Record a message that was handed to the dispatch channel at `now`.
    fn record(&mut self, id: String, created_at: u64, now: u64) {
        self.delivered.insert(id, created_at);
        self.newest = self.newest.max(created_at.min(now));
        if self.caught_up {
            self.settle();
        }
    }

    /// Mark stored events done for this run and let the floor move.
    fn mark_caught_up(&mut self) {
        self.caught_up = true;
        self.settle();
    }

    /// Raise the floor to the look-back window below the newest delivered
    /// message and drop ids under it.
    fn settle(&mut self) {
        self.floor = self
            .floor
            .max(self.newest.saturating_sub(CATCH_UP_LOOKBACK_SECS));
        let floor = self.floor;
        self.delivered.retain(|_, at| *at >= floor);
    }

    /// Load the saved cursor. `Ok(None)` means the file is absent: a first
    /// run. A read error or corrupt content is returned, so the listener
    /// stops rather than overwrite a cursor whose backlog it would skip.
    fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).context("Failed to read Nostr inbox state"),
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .with_context(|| format!("Corrupt Nostr inbox state at {}", path.display()))
    }

    /// Write the cursor atomically and durably: temp file synced to disk,
    /// renamed over the old one, then the directory synced.
    fn save(&self, path: &Path) -> Result<()> {
        let dir = path
            .parent()
            .context("Nostr inbox state path has no parent")?;
        std::fs::create_dir_all(dir).context("Failed to create Nostr state dir")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let bytes = serde_json::to_vec(self).context("Failed to encode Nostr inbox state")?;
        let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp, path)?;
            #[cfg(unix)]
            std::fs::File::open(dir)?.sync_all()?;
            Ok(())
        };
        if let Err(e) = write() {
            let _ = std::fs::remove_file(&tmp);
            return Err(e).context("Failed to write Nostr inbox state");
        }
        Ok(())
    }
}

/// The alias's state file. The inbox listener and approval prompts both write
/// it, each holding `next_approval` while it does, so neither overwrites the
/// other's part with a stale value.
struct StateFile<'a> {
    path: &'a Path,
    /// Lowest approval number not yet handed out in this process.
    next_approval: &'a std::sync::Mutex<u64>,
}

impl StateFile<'_> {
    /// Save the listener's `cursor`, carrying the approval counter forward.
    fn save_cursor(&self, cursor: &mut InboxCursor) -> Result<()> {
        let mut next = lock_counter(self.next_approval);
        cursor.next_approval = cursor.next_approval.max(*next);
        *next = cursor.next_approval;
        cursor.save(self.path)
    }

    /// Hand out the next approval number, saved before it is returned so a
    /// restart never hands it out again. Without a state file yet, the
    /// cursor written is the one a first start would write.
    fn take_approval_number(&self) -> Result<u64> {
        let mut next = lock_counter(self.next_approval);
        let mut state = InboxCursor::load(self.path)?
            .unwrap_or_else(|| InboxCursor::starting_at(Timestamp::now().as_secs()));
        let number = state.next_approval.max(*next).max(1);
        let following = number
            .checked_add(1)
            .context("Nostr approval numbers exhausted")?;
        state.next_approval = following;
        state.save(self.path)?;
        *next = following;
        Ok(number)
    }
}

/// The counter's guard. A panic elsewhere cannot leave a bare `u64` in a
/// broken state, so a poisoned lock is still used.
fn lock_counter(counter: &std::sync::Mutex<u64>) -> std::sync::MutexGuard<'_, u64> {
    counter
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Track which relays have yet to finish sending stored events for
/// `subscription`. Returns `true` when `message` empties `pending`. An
/// `auth-required` CLOSED keeps the relay pending, because the client
/// authenticates and resubscribes; any other CLOSED means it sends nothing.
fn stored_events_done(
    pending: &mut HashSet<RelayUrl>,
    subscription: &SubscriptionId,
    relay_url: &RelayUrl,
    message: &RelayMessage<'_>,
) -> bool {
    let finished = match message {
        RelayMessage::EndOfStoredEvents(id) => id.as_ref() == subscription,
        RelayMessage::Closed {
            subscription_id,
            message,
        } => subscription_id.as_ref() == subscription && !message.starts_with("auth-required:"),
        _ => false,
    };
    finished && pending.remove(relay_url) && pending.is_empty()
}

/// State file for `alias` under the data dir's `state/`. Characters outside
/// `[A-Za-z0-9_-]` become `_` so an alias cannot leave the state dir.
fn inbox_state_path(data_dir: &Path, alias: &str) -> PathBuf {
    let name: String = alias
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    data_dir
        .join("state")
        .join("nostr")
        .join(format!("{name}.json"))
}

/// Inner id of a NIP-17 rumor, computed from its content rather than taken
/// from the sender-supplied `id` field.
fn rumor_message_id(rumor: &UnsignedEvent) -> String {
    EventId::new(
        &rumor.pubkey,
        &rumor.created_at,
        &rumor.kind,
        &rumor.tags,
        &rumor.content,
    )
    .to_hex()
}

/// Save `cursor` when a state file is configured; a failure is logged and the
/// in-memory cursor keeps deduplicating for this run.
fn persist_cursor(cursor: &mut InboxCursor, state_file: Option<&StateFile<'_>>) {
    if let Some(file) = state_file
        && let Err(e) = file.save_cursor(cursor)
    {
        ::zeroclaw_log::record!(
            WARN,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                .with_outcome(::zeroclaw_log::EventOutcome::Unknown)
                .with_attrs(::serde_json::json!({"error": format!("{e:#}")})),
            "Failed to persist Nostr inbox state"
        );
    }
}

/// Hand `msg` to the dispatch channel, then record it as delivered. A message
/// is recorded only after it is queued, so a failure before that point
/// redelivers it on restart. Returns `false` when the receiver is gone.
async fn dispatch_and_record(
    tx: &tokio::sync::mpsc::Sender<ChannelMessage>,
    msg: ChannelMessage,
    cursor: &mut InboxCursor,
    state_file: Option<&StateFile<'_>>,
    inner_id: String,
    created_at: u64,
    now: u64,
) -> bool {
    if tx.send(msg).await.is_err() {
        return false;
    }
    cursor.record(inner_id, created_at, now);
    persist_cursor(cursor, state_file);
    true
}

/// Nostr channel supporting NIP-04 (legacy) and NIP-17 (gift-wrapped) private messages.
/// Replies use the same protocol the sender used. Unsolicited sends default to NIP-17.
pub struct NostrChannel {
    client: Client,
    public_key: PublicKey,
    /// The alias key under `[channels.nostr.<alias>]` this handle is
    /// bound to. Used to scope peer-group writes and resolver lookups.
    alias: String,
    /// Resolves inbound external peers from canonical state at message-time.
    /// No cache (see AGENTS.md "Single Source Of Truth").
    peer_resolver: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Tracks last-seen protocol per sender pubkey so replies match.
    sender_protocols: Arc<RwLock<HashMap<PublicKey, NostrProtocol>>>,
    /// Data dir holding the inbox cursor. Without it, messages sent while
    /// the channel was down are not caught up after a restart.
    data_dir: Option<PathBuf>,
    /// Tool approval prompts awaiting a reply, by number. In memory only: a
    /// prompt does not survive a restart, and a late reply to it is answered
    /// as expired.
    pending_approvals: PendingApprovals,
    /// Lowest approval number not yet handed out in this process. The saved
    /// counter in the state file is the source of truth across restarts; this
    /// also serializes writes to that file.
    next_approval: std::sync::Mutex<u64>,
    /// Seconds to wait for an approval reply before denying. Set from
    /// `channels.nostr.<alias>.approval_timeout_secs`.
    approval_timeout_secs: u64,
    /// When each requester's latest prompt ended unanswered; see
    /// [`BARE_REPLY_AFTER_TIMEOUT`].
    unanswered_endings: UnansweredEndings,
}

impl NostrChannel {
    /// Create a new Nostr channel. Parses the private key, builds the
    /// client, adds relays, and connects. The client is reused for all
    /// subsequent send/listen/health_check calls.
    pub async fn new(
        private_key: &str,
        relays: Vec<String>,
        alias: impl Into<String>,
        peer_resolver: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    ) -> Result<Self> {
        let keys = Keys::parse(private_key).context("Invalid Nostr private key")?;
        let public_key = keys.public_key();

        // NIP-42: answer relay AUTH challenges with the bot key. The pool
        // then re-sends REQs and EVENTs the relay refused as auth-required.
        let client = Client::builder()
            .signer(keys)
            .opts(ClientOptions::new().automatic_authentication(true))
            .build();
        for relay in &relays {
            client
                .add_relay(relay.as_str())
                .await
                .with_context(|| format!("Failed to add relay: {relay}"))?;
        }
        client.connect().await;

        Ok(Self {
            client,
            public_key,
            alias: alias.into(),
            peer_resolver,
            sender_protocols: Arc::new(RwLock::new(HashMap::new())),
            data_dir: None,
            pending_approvals: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            next_approval: std::sync::Mutex::new(1),
            approval_timeout_secs: 300,
            unanswered_endings: std::sync::Mutex::new(HashMap::new()),
        })
    }

    /// Seconds to wait for an approval reply before denying.
    pub fn with_approval_timeout_secs(mut self, secs: u64) -> Self {
        self.approval_timeout_secs = secs;
        self
    }

    /// Persist the inbox cursor under the data dir `dir`, so DMs sent while
    /// the channel was down are delivered after a restart. The data dir does
    /// not change when the channel moves to another agent.
    pub fn with_data_dir(mut self, dir: PathBuf) -> Self {
        self.data_dir = Some(dir);
        self
    }

    /// Return the alias under `[channels.nostr.<alias>]` that this
    /// channel handle is bound to.
    pub fn alias(&self) -> &str {
        &self.alias
    }

    /// Path of this alias's state file, when a data dir is set.
    fn state_path(&self) -> Option<PathBuf> {
        self.data_dir
            .as_deref()
            .map(|dir| inbox_state_path(dir, &self.alias))
    }

    /// Hand out the next approval number. With a data dir it is saved before
    /// it is returned, so a restart never reuses it; without one it is unique
    /// for this process only.
    fn take_approval_number(&self) -> Result<u64> {
        if let Some(path) = self.state_path() {
            return StateFile {
                path: &path,
                next_approval: &self.next_approval,
            }
            .take_approval_number();
        }
        let mut next = lock_counter(&self.next_approval);
        let number = (*next).max(1);
        *next = number
            .checked_add(1)
            .context("Nostr approval numbers exhausted")?;
        Ok(number)
    }

    /// Resolve allowed peers at message-time and check whether `pubkey` is
    /// authorized. Matches on the bare hex form (Nostr canonical wire
    /// representation); npub-prefixed bech32 entries in config are
    /// normalized to hex before comparison.
    fn is_pubkey_allowed(&self, pubkey: &PublicKey) -> bool {
        let peers: Vec<String> = (self.peer_resolver)()
            .into_iter()
            .map(|p| {
                if p == "*" {
                    return p;
                }
                // A deny entry carries its marker through normalization;
                // stripping it here would turn the deny into a grant, and
                // leaving the npub unparsed would make it match nothing.
                let (prefix, key) = match p.strip_prefix(crate::allowlist::DENY_PREFIX) {
                    Some(key) => ("!", key.to_string()),
                    None => ("", p.clone()),
                };
                // Best-effort normalize: bech32 npub -> hex. Invalid
                // entries fall through as-is and simply won't match.
                let key = PublicKey::parse(&key).map_or(key, |pk| pk.to_hex());
                format!("{prefix}{key}")
            })
            .collect();
        crate::allowlist::is_user_allowed(
            &peers,
            &pubkey.to_hex(),
            crate::allowlist::Match::Sensitive,
        )
    }

    /// Send one DM in `protocol` and return its inner id: the rumor id for
    /// NIP-17, the event id for NIP-04. `created_at` dates the NIP-17 rumor or
    /// the NIP-04 event; `None` uses the current time.
    async fn send_part(
        &self,
        recipient: PublicKey,
        protocol: NostrProtocol,
        content: &str,
        created_at: Option<Timestamp>,
    ) -> Result<String> {
        let inner_id = match protocol {
            NostrProtocol::Nip17 => {
                // NIP-17: gift-wrapped private message. The rumor is built
                // here rather than by `send_private_msg` so its id is known.
                let mut builder = EventBuilder::private_msg_rumor(recipient, content);
                if let Some(created_at) = created_at {
                    builder = builder.custom_created_at(created_at);
                }
                let rumor = builder.build(self.public_key);
                let inner_id = rumor_message_id(&rumor);
                let signer = self.client.signer().await.context("No signer on client")?;
                let wrap = EventBuilder::gift_wrap(&signer, &recipient, rumor, [])
                    .await
                    .context("Failed to send NIP-17 message")?;
                let output = self
                    .client
                    .send_event(&wrap)
                    .await
                    .context("Failed to send NIP-17 message")?;
                if created_at.is_some() {
                    require_accepted(&output)?;
                }
                ::zeroclaw_log::record!(
                    DEBUG,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note),
                    &format!(
                        "Sent NIP-17 message to {}",
                        recipient.to_bech32().unwrap_or_default()
                    )
                );
                inner_id
            }
            NostrProtocol::Nip04 => {
                // NIP-04: legacy encrypted DM (kind 4)
                let signer = self.client.signer().await.context("No signer on client")?;
                let encrypted = signer
                    .nip04_encrypt(&recipient, content)
                    .await
                    .context("NIP-04 encryption failed")?;
                let mut builder = EventBuilder::new(Kind::EncryptedDirectMessage, encrypted)
                    .tag(Tag::public_key(recipient));
                if let Some(created_at) = created_at {
                    builder = builder.custom_created_at(created_at);
                }
                let output = self
                    .client
                    .send_event_builder(builder)
                    .await
                    .context("Failed to send NIP-04 message")?;
                if created_at.is_some() {
                    require_accepted(&output)?;
                }
                ::zeroclaw_log::record!(
                    DEBUG,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note),
                    &format!(
                        "Sent NIP-04 message to {}",
                        recipient.to_bech32().unwrap_or_default()
                    )
                );
                output.val.to_hex()
            }
        };

        Ok(inner_id)
    }

    /// Send `content` to `recipient` in the protocol they last used, split
    /// into parts when it is too long for one DM. Returns each part's inner id.
    async fn send_dm(&self, recipient: PublicKey, content: &str) -> Result<Vec<String>> {
        // Look up which protocol this recipient last used; default to NIP-17
        let protocol = {
            let map = self.sender_protocols.read().await;
            map.get(&recipient).copied().unwrap_or(NostrProtocol::Nip17)
        };

        let parts = split_reply(content)?;
        if parts.len() <= 1 {
            return Ok(vec![
                self.send_part(recipient, protocol, content, None).await?,
            ]);
        }
        let now = Timestamp::now().as_secs();
        send_parts_in_order(&parts, |index, part| {
            let created_at = Timestamp::from_secs(part_created_at(now, index));
            self.send_part(recipient, protocol, part, Some(created_at))
        })
        .await
    }

    /// Answer an approval reply from `responder` (hex) and return the text to
    /// send back. A numbered reply resolves its prompt; a number that is
    /// unknown, expired or not this responder's gets the expired answer.
    ///
    /// A bare word resolves the prompt its single `e` tag names, `always`
    /// included, since the tag picks the exact prompt; a tagged word naming
    /// no pending prompt resolves nothing. Without any tag a bare `approve`
    /// or `deny` resolves a prompt only when all hold: the listener
    /// is `live` (past catch-up, so the word is not a replay from before a
    /// restart), exactly one prompt is pending for this responder (a DM chat
    /// is its sender), that prompt's send completed before the word reached
    /// the bot, and no earlier prompt to this responder ended unanswered
    /// within [`BARE_REPLY_AFTER_TIMEOUT`] before it. Bare
    /// `always` extends beyond this call, so it always needs the number.
    /// Otherwise the answer asks for the number.
    async fn answer_approval_reply(
        &self,
        responder: &str,
        reply: ApprovalReply,
        arrival: &Arrival<'_>,
        live: bool,
    ) -> String {
        let (number, response) = match reply {
            ApprovalReply::Numbered { number, response } => (number, response),
            ApprovalReply::LegacyCode { word } => {
                return get_required_cli_string_with_args(
                    "channel-nostr-approval-number-required",
                    &[("word", word)],
                );
            }
            ApprovalReply::Bare { word, response } => {
                let target = {
                    let pending = self.pending_approvals.lock().await;
                    let tagged = pending.iter().find(|(_, entry)| {
                        entry.requester == responder
                            && entry
                                .prompt_ids
                                .iter()
                                .any(|id| arrival.reply_to.contains(id))
                    });
                    match tagged {
                        Some((key, _)) => Some(key.clone()),
                        None if live && !arrival.is_reply && word != APPROVAL_REPLY_ALWAYS => {
                            let mut mine = pending.iter().filter(|(_, e)| e.requester == responder);
                            match (mine.next(), mine.next()) {
                                (Some((key, entry)), None)
                                    if entry
                                        .sent_at
                                        .is_some_and(|sent| arrival.received_at >= sent)
                                        && !self.ended_unanswered_recently(responder, arrival) =>
                                {
                                    Some(key.clone())
                                }
                                _ => None,
                            }
                        }
                        None => None,
                    }
                };
                match target.and_then(|key| key.parse().ok()) {
                    Some(number) => (number, response),
                    None => {
                        return get_required_cli_string_with_args(
                            "channel-nostr-approval-number-required",
                            &[("word", word)],
                        );
                    }
                }
            }
        };
        match resolve_approval(&self.pending_approvals, number, responder, response.clone()).await {
            PendingApprovalResolution::Resolved => approval_ack(&response, number),
            resolution => {
                if resolution == PendingApprovalResolution::Rejected {
                    ::zeroclaw_log::record!(
                        WARN,
                        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                            .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                            .with_attrs(::serde_json::json!({"number": number})),
                        "Nostr approval reply from a sender other than the requester"
                    );
                }
                approval_notice("channel-nostr-approval-expired", number)
            }
        }
    }

    /// Whether a prompt to `responder` ended unanswered less than
    /// [`BARE_REPLY_AFTER_TIMEOUT`] before `arrival`, or after it.
    fn ended_unanswered_recently(&self, responder: &str, arrival: &Arrival<'_>) -> bool {
        self.unanswered_endings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(responder)
            .is_some_and(|ended| {
                arrival.received_at.saturating_duration_since(*ended) < BARE_REPLY_AFTER_TIMEOUT
            })
    }

    /// Route an inbound DM from an allowed sender, dated by its
    /// `timestamp`. An approval reply is answered here and never reaches the
    /// agent; anything else is queued. Both are recorded in the cursor, so a
    /// restart does not handle them again.
    async fn route_inbound(
        &self,
        tx: &tokio::sync::mpsc::Sender<ChannelMessage>,
        msg: ChannelMessage,
        arrival: &Arrival<'_>,
        cursor: &mut InboxCursor,
        state_file: Option<&StateFile<'_>>,
        inner_id: String,
    ) -> Routed {
        let created_at = msg.timestamp;
        let now = Timestamp::now().as_secs();
        if let Some(reply) = parse_approval_reply(&msg.content) {
            let answer = self
                .answer_approval_reply(&msg.sender, reply, arrival, cursor.caught_up)
                .await;
            cursor.record(inner_id, created_at, now);
            persist_cursor(cursor, state_file);
            return Routed::Answered(answer);
        }
        if dispatch_and_record(tx, msg, cursor, state_file, inner_id, created_at, now).await {
            Routed::Dispatched
        } else {
            Routed::BusClosed
        }
    }

    /// Prompt `requester` (hex) through `send_text` and wait until `deadline`
    /// for a reply. On timeout the prompt is withdrawn, a timed-out notice is
    /// sent, and the result is a deny attributed to the timeout. Dropping the
    /// future withdraws the prompt. Any ending other than an operator answer
    /// is recorded for [`BARE_REPLY_AFTER_TIMEOUT`].
    async fn run_approval<F, Fut>(
        &self,
        requester: &str,
        request: &ChannelApprovalRequest,
        deadline: tokio::time::Instant,
        send_text: F,
    ) -> Result<AttributedApprovalResponse>
    where
        F: Fn(String) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<String>>>,
    {
        // The number is saved before the prompt goes out, and registered
        // before sending so a fast reply finds the prompt.
        let number = self.take_approval_number()?;
        let code = number.to_string();
        let (tx, mut rx) = oneshot::channel();
        self.pending_approvals.lock().await.insert(
            code.clone(),
            PendingNostrApproval {
                sender: tx,
                requester: requester.to_string(),
                prompt_ids: Vec::new(),
                sent_at: None,
            },
        );
        let text = approval_prompt(number, request);
        let mut guard =
            PendingApprovalGuard::new(Arc::clone(&self.pending_approvals), code.clone());
        // Declared after the guard so a withdrawal records the ending before
        // the guard removes the prompt. Every other ending disarms it.
        let mut withdrawn = UnansweredMark {
            endings: &self.unanswered_endings,
            requester: Some(requester),
        };

        match tokio::time::timeout_at(deadline, send_text(text)).await {
            Ok(Ok(prompt_ids)) => {
                if let Some(entry) = self.pending_approvals.lock().await.get_mut(&code) {
                    entry.prompt_ids = prompt_ids;
                    entry.sent_at = Some(tokio::time::Instant::now());
                }
            }
            Ok(Err(error)) => {
                // A reply to a part that did arrive may have claimed the
                // prompt first; its answer was acknowledged, so it stands.
                let claimed = {
                    let mut pending = self.pending_approvals.lock().await;
                    let claimed = pending.remove(&code).is_some();
                    if claimed {
                        record_unanswered_ending(&self.unanswered_endings, requester);
                    }
                    claimed
                };
                guard.disarm();
                withdrawn.disarm();
                if !claimed
                    && let Ok(Ok(response)) =
                        tokio::time::timeout(APPROVAL_CLAIM_GRACE, &mut rx).await
                {
                    return Ok(AttributedApprovalResponse::operator(response));
                }
                return Err(error);
            }
            Err(_) => {
                let response = self
                    .resolve_after_deadline(requester, number, &mut rx, &send_text)
                    .await;
                guard.disarm();
                withdrawn.disarm();
                return Ok(response);
            }
        }

        let response = match tokio::time::timeout_at(deadline, &mut rx).await {
            Ok(Ok(response)) => {
                guard.disarm();
                withdrawn.disarm();
                AttributedApprovalResponse::operator(response)
            }
            Ok(Err(_)) => {
                record_unanswered_ending(&self.unanswered_endings, requester);
                withdrawn.disarm();
                guard.remove().await;
                AttributedApprovalResponse::from_runtime(
                    ChannelApprovalResponse::Deny,
                    ApprovalSource::Unreachable,
                )
            }
            Err(_) => {
                let response = self
                    .resolve_after_deadline(requester, number, &mut rx, &send_text)
                    .await;
                guard.disarm();
                withdrawn.disarm();
                response
            }
        };
        Ok(response)
    }

    /// Decide an approval after its deadline. Removing the pending entry is
    /// the claim: winning it makes the outcome a timed-out deny, announced to
    /// the requester. Losing it means a reply claimed first and its response
    /// is in flight, so it is taken rather than overridden.
    async fn resolve_after_deadline<F, Fut>(
        &self,
        requester: &str,
        number: u64,
        rx: &mut oneshot::Receiver<ChannelApprovalResponse>,
        send_text: &F,
    ) -> AttributedApprovalResponse
    where
        F: Fn(String) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<String>>>,
    {
        let timed_out = AttributedApprovalResponse::from_runtime(
            ChannelApprovalResponse::Deny,
            ApprovalSource::TimedOut,
        );
        let claimed = {
            let mut pending = self.pending_approvals.lock().await;
            let claimed = pending.remove(&number.to_string()).is_some();
            // Recorded before the lock is released, so no bare word can
            // reach another pending prompt while the notice is sent.
            if claimed {
                record_unanswered_ending(&self.unanswered_endings, requester);
            }
            claimed
        };
        if claimed {
            let notice = approval_notice("channel-nostr-approval-timed-out", number);
            let sent = tokio::time::timeout(APPROVAL_NOTICE_TIMEOUT, send_text(notice)).await;
            if !matches!(sent, Ok(Ok(_))) {
                ::zeroclaw_log::record!(
                    WARN,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                        .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                        .with_attrs(::serde_json::json!({"number": number})),
                    "Failed to send Nostr approval timeout notice"
                );
            }
            return timed_out;
        }
        match tokio::time::timeout(APPROVAL_CLAIM_GRACE, rx).await {
            Ok(Ok(response)) => AttributedApprovalResponse::operator(response),
            _ => timed_out,
        }
    }

    async fn request_approval_until(
        &self,
        recipient: &str,
        request: &ChannelApprovalRequest,
        deadline: tokio::time::Instant,
    ) -> Result<Option<AttributedApprovalResponse>> {
        let recipient =
            PublicKey::parse(recipient).context("Invalid recipient Nostr public key")?;
        let response = self
            .run_approval(&recipient.to_hex(), request, deadline, |text| async move {
                self.send_dm(recipient, &text).await
            })
            .await?;
        Ok(Some(response))
    }
}

impl ::zeroclaw_api::attribution::Attributable for NostrChannel {
    fn role(&self) -> ::zeroclaw_api::attribution::Role {
        ::zeroclaw_api::attribution::Role::Channel(::zeroclaw_api::attribution::ChannelKind::Nostr)
    }
    fn alias(&self) -> &str {
        &self.alias
    }
}

#[async_trait]
impl Channel for NostrChannel {
    fn name(&self) -> &str {
        "nostr"
    }

    async fn send(&self, message: &SendMessage) -> Result<()> {
        let recipient =
            PublicKey::parse(&message.recipient).context("Invalid recipient Nostr public key")?;
        self.send_dm(recipient, &message.content).await.map(|_| ())
    }

    async fn listen(&self, tx: tokio::sync::mpsc::Sender<ChannelMessage>) -> Result<()> {
        let listen_start = Timestamp::now().as_secs();
        let state_path = self.state_path();
        let state_file = state_path.as_deref().map(|path| StateFile {
            path,
            next_approval: &self.next_approval,
        });
        let saved = match state_path.as_deref() {
            Some(path) => InboxCursor::load(path)?,
            None => None,
        };

        // Subscribe to both NIP-04 (kind 4) and NIP-17/gift-wrap (kind 1059).
        // Messages are admitted below on their real timestamp (rumor.created_at
        // for NIP-17, since the outer gift-wrap timestamp is backdated) and
        // their inner id.
        let filter = Filter::new()
            .pubkey(self.public_key)
            .kinds(vec![Kind::EncryptedDirectMessage, Kind::GiftWrap]);
        let (mut cursor, filter) = match saved {
            // Resume: ask for every wrap that could hold a message at or above
            // the saved floor, unbounded so catch-up is not truncated.
            Some(cursor) => {
                let since =
                    Timestamp::from_secs(cursor.floor.saturating_sub(CATCH_UP_LOOKBACK_SECS));
                (cursor, filter.since(since))
            }
            // First start: skip history, so a fresh install does not replay
            // old DMs. limit(10) keeps the initial backlog small. The start
            // time must be saved before listening, so a restart before the
            // first DM still catches up.
            None => {
                let mut cursor = InboxCursor::starting_at(listen_start);
                if let Some(file) = &state_file {
                    file.save_cursor(&mut cursor)?;
                }
                (cursor, filter.limit(10))
            }
        };

        // One receiver for the whole listen, taken before subscribing: each
        // notifications() call only sees later events, so a fresh receiver
        // per event would drop catch-up events that arrive in a burst.
        let mut notifications = self.client.notifications();
        // Replaceable, so publishing on every start leaves one list per relay.
        let client = self.client.clone();
        ::zeroclaw_spawn::spawn!(async move { publish_inbox_relays(&client).await });
        let subscribed = self
            .client
            .subscribe(filter, None)
            .await
            .context("Failed to subscribe to Nostr events")?;
        let subscription = subscribed.val;
        let mut pending_relays = subscribed.success;

        ::zeroclaw_log::record!(
            INFO,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note),
            &format!(
                "channel listening as {}",
                self.public_key.to_bech32().unwrap_or_default()
            )
        );

        let sender_protocols = Arc::clone(&self.sender_protocols);
        let signer = self.client.signer().await.context("No signer on client")?;

        // Events are taken from relay messages, which carry every verified
        // copy, rather than from pool Event notifications, which fire once per
        // event per process: after a lagged receiver restarts the listener,
        // the resubscription must see the dropped events again.
        let outcome = loop {
            let notification = match notifications.recv().await {
                Ok(notification) => notification,
                Err(e) => break Err(e).context("Nostr notification receiver failed"),
            };
            let received_at = tokio::time::Instant::now();

            match notification {
                RelayPoolNotification::Message {
                    message: RelayMessage::Event { event, .. },
                    ..
                } => {
                    let result = match event.kind {
                        Kind::EncryptedDirectMessage => {
                            // NIP-04: created_at is the real timestamp (no jitter)
                            let inner_id = event.id.to_hex();
                            let created_at = event.created_at.as_secs();
                            if !cursor.admits(&inner_id, created_at) {
                                continue;
                            }
                            if !self.is_pubkey_allowed(&event.pubkey) {
                                ::zeroclaw_log::record!(
                                    WARN,
                                    ::zeroclaw_log::Event::new(
                                        module_path!(),
                                        ::zeroclaw_log::Action::Note
                                    )
                                    .with_outcome(::zeroclaw_log::EventOutcome::Unknown),
                                    &format!(
                                        "Nostr: ignoring NIP-04 message from unauthorized pubkey: {}",
                                        event.pubkey.to_hex()
                                    )
                                );
                                continue;
                            }
                            match signer.nip04_decrypt(&event.pubkey, &event.content).await {
                                Ok(content) => {
                                    let sender = event.pubkey;
                                    sender_protocols
                                        .write()
                                        .await
                                        .insert(sender, NostrProtocol::Nip04);
                                    Some((
                                        inner_id,
                                        event.id.to_hex(),
                                        sender.to_hex(),
                                        content,
                                        created_at,
                                        reply_targets(&event.tags),
                                        is_reply(&event.tags),
                                    ))
                                }
                                Err(e) => {
                                    ::zeroclaw_log::record!(
                                        WARN,
                                        ::zeroclaw_log::Event::new(
                                            module_path!(),
                                            ::zeroclaw_log::Action::Note
                                        )
                                        .with_outcome(::zeroclaw_log::EventOutcome::Unknown)
                                        .with_attrs(
                                            ::serde_json::json!({"error": format!("{}", e)})
                                        ),
                                        "Failed to decrypt NIP-04 message"
                                    );
                                    None
                                }
                            }
                        }
                        Kind::GiftWrap => {
                            // NIP-17: unwrap first, then check the rumor's created_at
                            // (the outer gift-wrap timestamp is jittered for privacy)
                            match self.client.unwrap_gift_wrap(&event).await {
                                Ok(unwrapped) => {
                                    let rumor = unwrapped.rumor;
                                    let inner_id = rumor_message_id(&rumor);
                                    let created_at = rumor.created_at.as_secs();
                                    if !cursor.admits(&inner_id, created_at) {
                                        continue;
                                    }
                                    let sender = rumor.pubkey;
                                    if !self.is_pubkey_allowed(&sender) {
                                        ::zeroclaw_log::record!(
                                            WARN,
                                            ::zeroclaw_log::Event::new(
                                                module_path!(),
                                                ::zeroclaw_log::Action::Note
                                            )
                                            .with_outcome(::zeroclaw_log::EventOutcome::Unknown),
                                            &format!(
                                                "Nostr: ignoring NIP-17 message from unauthorized pubkey: {}",
                                                sender.to_hex()
                                            )
                                        );
                                        continue;
                                    }
                                    sender_protocols
                                        .write()
                                        .await
                                        .insert(sender, NostrProtocol::Nip17);
                                    Some((
                                        inner_id,
                                        event.id.to_hex(),
                                        sender.to_hex(),
                                        rumor.content.clone(),
                                        created_at,
                                        reply_targets(&rumor.tags),
                                        is_reply(&rumor.tags),
                                    ))
                                }
                                Err(e) => {
                                    ::zeroclaw_log::record!(
                                        WARN,
                                        ::zeroclaw_log::Event::new(
                                            module_path!(),
                                            ::zeroclaw_log::Action::Note
                                        )
                                        .with_outcome(::zeroclaw_log::EventOutcome::Unknown)
                                        .with_attrs(
                                            ::serde_json::json!({"error": format!("{}", e)})
                                        ),
                                        "Failed to unwrap NIP-17 gift wrap"
                                    );
                                    None
                                }
                            }
                        }
                        _ => None,
                    };

                    if let Some((
                        inner_id,
                        id,
                        sender_hex,
                        content,
                        timestamp,
                        reply_to,
                        is_reply,
                    )) = result
                    {
                        let msg = ChannelMessage {
                            id,
                            sender: sender_hex.clone(),
                            reply_target: sender_hex.clone(),
                            content,
                            channel: "nostr".to_string(),
                            channel_alias: Some(self.alias.clone()),
                            timestamp,
                            thread_ts: None,
                            interruption_scope_id: None,
                            attachments: vec![],
                            subject: None,

                            ..Default::default()
                        };
                        let arrival = Arrival {
                            reply_to: &reply_to,
                            is_reply,
                            received_at,
                        };
                        let routed = self
                            .route_inbound(
                                &tx,
                                msg,
                                &arrival,
                                &mut cursor,
                                state_file.as_ref(),
                                inner_id,
                            )
                            .await;
                        // Bounded, so a stalled relay cannot hold up the inbox.
                        if let Routed::Answered(answer) = &routed
                            && let Ok(recipient) = PublicKey::parse(&sender_hex)
                            && let Err(e) = tokio::time::timeout(
                                APPROVAL_NOTICE_TIMEOUT,
                                self.send_dm(recipient, answer),
                            )
                            .await
                            .map_err(anyhow::Error::from)
                            .and_then(|sent| sent)
                        {
                            ::zeroclaw_log::record!(
                                WARN,
                                ::zeroclaw_log::Event::new(
                                    module_path!(),
                                    ::zeroclaw_log::Action::Note
                                )
                                .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                                .with_attrs(::serde_json::json!({"error": format!("{e:#}")})),
                                "Failed to answer Nostr approval reply"
                            );
                        }
                        if routed == Routed::BusClosed {
                            ::zeroclaw_log::record!(
                                INFO,
                                ::zeroclaw_log::Event::new(
                                    module_path!(),
                                    ::zeroclaw_log::Action::Note
                                ),
                                "listener: message bus closed, stopping"
                            );
                            break Ok(());
                        }
                    }
                }
                RelayPoolNotification::Shutdown => {
                    ::zeroclaw_log::record!(
                        INFO,
                        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note),
                        "relay pool shut down"
                    );
                    break Ok(());
                }
                RelayPoolNotification::Event { .. } => {}
                RelayPoolNotification::Message {
                    relay_url, message, ..
                } => {
                    if !cursor.caught_up
                        && stored_events_done(
                            &mut pending_relays,
                            &subscription,
                            &relay_url,
                            &message,
                        )
                    {
                        cursor.mark_caught_up();
                        persist_cursor(&mut cursor, state_file.as_ref());
                    }
                }
            }
        };

        // A restarted listener subscribes again; drop this subscription so
        // they do not pile up on the shared client.
        self.client.unsubscribe(&subscription).await;
        outcome
    }

    async fn health_check(&self) -> bool {
        self.client
            .relays()
            .await
            .values()
            .any(|r| r.is_connected())
    }

    async fn start_typing(&self, _recipient: &str) -> anyhow::Result<()> {
        // No typing-indicator concept in any published NIP.
        Ok(())
    }

    async fn stop_typing(&self, _recipient: &str) -> anyhow::Result<()> {
        Ok(())
    }

    /// Delegates to [`Self::request_approval_attributed`] and drops the
    /// provenance, so the prompt and timeout logic lives in one place.
    async fn request_approval(
        &self,
        recipient: &str,
        request: &ChannelApprovalRequest,
    ) -> Result<Option<ChannelApprovalResponse>> {
        Ok(self
            .request_approval_attributed(recipient, request)
            .await?
            .map(|attributed| attributed.response))
    }

    async fn request_approval_attributed(
        &self,
        recipient: &str,
        request: &ChannelApprovalRequest,
    ) -> Result<Option<AttributedApprovalResponse>> {
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(self.approval_timeout_secs);
        self.request_approval_until(recipient, request, deadline)
            .await
    }

    async fn request_approval_attributed_with_timeout(
        &self,
        recipient: &str,
        request: &ChannelApprovalRequest,
        timeout: Duration,
    ) -> Result<Option<AttributedApprovalResponse>> {
        self.request_approval_until(recipient, request, tokio::time::Instant::now() + timeout)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn empty_allowlist_denies_all() {
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(Vec::new),
        )
        .await
        .unwrap();
        let pk = Keys::generate().public_key();
        assert!(!ch.is_pubkey_allowed(&pk));
    }

    #[tokio::test]
    async fn deny_written_as_npub_survives_hex_normalization() {
        // Entries are normalized from bech32 to hex before matching. A deny
        // marker has to be normalized too, or it never matches the sender's
        // hex key and the wildcard admits an ignored account.
        let keys = Keys::generate();
        let denied = Keys::generate().public_key();
        let denied_npub = denied.to_bech32().unwrap();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(move || vec!["*".into(), format!("!{denied_npub}")]),
        )
        .await
        .unwrap();
        assert!(!ch.is_pubkey_allowed(&denied));
        assert!(ch.is_pubkey_allowed(&Keys::generate().public_key()));
    }

    #[tokio::test]
    async fn wildcard_allows_all() {
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(|| vec!["*".into()]),
        )
        .await
        .unwrap();
        let pk = Keys::generate().public_key();
        assert!(ch.is_pubkey_allowed(&pk));
    }

    #[tokio::test]
    async fn specific_pubkeys_match_by_hex() {
        let k1 = Keys::generate();
        let k2 = Keys::generate();
        let k3 = Keys::generate();
        let allowed_hex = vec![k1.public_key().to_hex(), k2.public_key().to_hex()];
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(move || allowed_hex.clone()),
        )
        .await
        .unwrap();
        assert!(ch.is_pubkey_allowed(&k1.public_key()));
        assert!(ch.is_pubkey_allowed(&k2.public_key()));
        assert!(!ch.is_pubkey_allowed(&k3.public_key()));
    }

    #[tokio::test]
    async fn npub_bech32_entry_matches_hex_pubkey() {
        // Resolver may return bech32 npub form; check it normalizes to hex.
        let k1 = Keys::generate();
        let npub = k1.public_key().to_bech32().unwrap();
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(move || vec![npub.clone()]),
        )
        .await
        .unwrap();
        assert!(ch.is_pubkey_allowed(&k1.public_key()));
    }

    #[tokio::test]
    async fn invalid_resolver_entry_does_not_match() {
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(|| vec!["not-a-valid-pubkey".into()]),
        )
        .await
        .unwrap();
        let pk = Keys::generate().public_key();
        assert!(!ch.is_pubkey_allowed(&pk));
    }

    #[tokio::test]
    async fn nostr_channel_name_is_nostr() {
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(Vec::new),
        )
        .await
        .unwrap();
        assert_eq!(ch.name(), "nostr");
    }

    #[tokio::test]
    async fn nostr_channel_stores_parsed_keys() {
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(Vec::new),
        )
        .await
        .unwrap();
        assert_eq!(ch.public_key, keys.public_key());
    }

    #[tokio::test]
    async fn new_rejects_invalid_key() {
        let result = NostrChannel::new(
            "not-a-valid-key",
            vec![],
            "nostr_test_alias",
            Arc::new(Vec::new),
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn health_check_false_with_no_relays() {
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(Vec::new),
        )
        .await
        .unwrap();
        assert!(!ch.health_check().await);
    }

    #[tokio::test]
    async fn default_protocol_is_nip17() {
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(Vec::new),
        )
        .await
        .unwrap();
        let map = ch.sender_protocols.read().await;
        let pk = Keys::generate().public_key();
        assert_eq!(map.get(&pk), None);
    }

    #[tokio::test]
    async fn sender_protocol_tracks_updates() {
        let keys = Keys::generate();
        let ch = NostrChannel::new(
            &keys.secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(Vec::new),
        )
        .await
        .unwrap();
        let pk = Keys::generate().public_key();
        {
            let mut map = ch.sender_protocols.write().await;
            map.insert(pk, NostrProtocol::Nip04);
        }
        {
            let map = ch.sender_protocols.read().await;
            assert_eq!(map.get(&pk), Some(&NostrProtocol::Nip04));
        }
        {
            let mut map = ch.sender_protocols.write().await;
            map.insert(pk, NostrProtocol::Nip17);
        }
        {
            let map = ch.sender_protocols.read().await;
            assert_eq!(map.get(&pk), Some(&NostrProtocol::Nip17));
        }
    }

    const T: u64 = 1_700_000_000;

    #[test]
    fn first_start_skips_history() {
        let cursor = InboxCursor::starting_at(T);
        assert!(!cursor.admits("aa", T - 1));
        assert!(cursor.admits("aa", T));
    }

    #[test]
    fn delivered_message_is_not_redelivered() {
        let mut cursor = InboxCursor::starting_at(T);
        cursor.record("aa".into(), T + 10, u64::MAX);
        assert!(!cursor.admits("aa", T + 10));
    }

    #[test]
    fn message_below_saved_floor_is_not_delivered() {
        let mut cursor = InboxCursor::starting_at(T);
        cursor.mark_caught_up();
        cursor.record("aa".into(), T + CATCH_UP_LOOKBACK_SECS + 10, u64::MAX);
        assert_eq!(cursor.floor, T + 10);
        assert!(!cursor.admits("bb", T + 9));
    }

    #[test]
    fn floor_holds_until_stored_events_are_done() {
        // After a long outage a relay may send a recent DM before an older
        // one; recording the recent one alone must not shut the older out.
        let mut cursor = InboxCursor::starting_at(T);
        cursor.record("recent".into(), T + 10 * CATCH_UP_LOOKBACK_SECS, u64::MAX);
        assert!(cursor.admits("older", T + 60));
        // Once every relay is done, the floor follows the newest message.
        cursor.mark_caught_up();
        assert_eq!(cursor.floor, T + 9 * CATCH_UP_LOOKBACK_SECS);
    }

    #[test]
    fn message_sent_while_down_is_delivered() {
        let mut cursor = InboxCursor::starting_at(T);
        cursor.record("aa".into(), T + 10, u64::MAX);
        // Same second as the saved message, different id.
        assert!(cursor.admits("bb", T + 10));
        // Sent after the saved message, before the next start.
        assert!(cursor.admits("cc", T + 3_600));
    }

    #[test]
    fn older_message_after_newer_one_is_still_delivered() {
        // Relays return stored events newest first, and sender clocks drift:
        // delivering a newer message must not shut out an older one.
        let mut cursor = InboxCursor::starting_at(T);
        cursor.mark_caught_up();
        cursor.record("newer".into(), T + 3_600, u64::MAX);
        assert!(cursor.admits("older", T + 60));
    }

    #[test]
    fn record_prunes_ids_below_floor() {
        let mut cursor = InboxCursor::starting_at(T);
        cursor.mark_caught_up();
        cursor.record("old".into(), T, u64::MAX);
        cursor.record("new".into(), T + CATCH_UP_LOOKBACK_SECS + 1, u64::MAX);
        assert!(!cursor.delivered.contains_key("old"));
        assert!(cursor.delivered.contains_key("new"));
        // A pruned id is still refused, by time.
        assert!(!cursor.admits("old", T));
    }

    #[tokio::test]
    async fn same_rumor_in_two_wraps_is_delivered_once() {
        let sender = Keys::generate();
        let receiver = Keys::generate();
        let rumor = EventBuilder::private_msg_rumor(receiver.public_key(), "hello")
            .build(sender.public_key());
        let wrap_a = EventBuilder::gift_wrap(&sender, &receiver.public_key(), rumor.clone(), [])
            .await
            .unwrap();
        let wrap_b = EventBuilder::gift_wrap(&sender, &receiver.public_key(), rumor, [])
            .await
            .unwrap();
        assert_ne!(wrap_a.id, wrap_b.id);

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let mut cursor = InboxCursor::default();
        for wrap in [&wrap_a, &wrap_b] {
            let unwrapped = UnwrappedGift::from_gift_wrap(&receiver, wrap)
                .await
                .unwrap();
            let id = rumor_message_id(&unwrapped.rumor);
            let at = unwrapped.rumor.created_at.as_secs();
            if cursor.admits(&id, at) {
                let msg = ChannelMessage {
                    id: wrap.id.to_hex(),
                    ..Default::default()
                };
                assert!(dispatch_and_record(&tx, msg, &mut cursor, None, id, at, u64::MAX).await);
            }
        }
        drop(tx);
        assert_eq!(rx.recv().await.map(|m| m.id), Some(wrap_a.id.to_hex()));
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn failed_send_does_not_advance_saved_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = inbox_state_path(dir.path(), "nostr_test_alias");
        let mut cursor = InboxCursor::starting_at(T);
        cursor.record("aa".into(), T, u64::MAX);
        cursor.save(&path).unwrap();
        let before = cursor.clone();

        let counter = std::sync::Mutex::new(1);
        let file = StateFile {
            path: &path,
            next_approval: &counter,
        };
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let delivered = dispatch_and_record(
            &tx,
            ChannelMessage::default(),
            &mut cursor,
            Some(&file),
            "bb".into(),
            T + 100,
            T + 200,
        )
        .await;
        assert!(!delivered);
        assert_eq!(cursor, before);
        assert_eq!(InboxCursor::load(&path).unwrap(), Some(before));
    }

    #[tokio::test]
    async fn delivered_message_is_saved_and_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = inbox_state_path(dir.path(), "nostr_test_alias");
        assert_eq!(InboxCursor::load(&path).unwrap(), None);

        let counter = std::sync::Mutex::new(1);
        let file = StateFile {
            path: &path,
            next_approval: &counter,
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let mut cursor = InboxCursor::starting_at(T);
        assert!(
            dispatch_and_record(
                &tx,
                ChannelMessage::default(),
                &mut cursor,
                Some(&file),
                "aa".into(),
                T,
                T + 100,
            )
            .await
        );
        let loaded = InboxCursor::load(&path).unwrap().unwrap();
        assert_eq!(loaded, cursor);
        assert!(!loaded.admits("aa", T));
    }

    #[tokio::test]
    async fn future_timestamp_is_recorded_as_now() {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let mut cursor = InboxCursor::starting_at(T);
        cursor.mark_caught_up();
        let now = T + CATCH_UP_LOOKBACK_SECS;
        let msg = ChannelMessage::default();
        assert!(
            dispatch_and_record(&tx, msg, &mut cursor, None, "aa".into(), now + 86_400, now).await
        );
        // The floor trails `now`, not the sender's future time.
        assert_eq!(cursor.floor, T);
        assert!(!cursor.admits("aa", now + 86_400));
        // Later traffic moves the floor past `now`; the id stays while its own
        // time is above the floor, so a replay is still refused.
        let later = now + CATCH_UP_LOOKBACK_SECS + 10;
        cursor.record("bb".into(), later, later);
        assert!(cursor.floor > now);
        assert!(!cursor.admits("aa", now + 86_400));
    }

    #[test]
    fn corrupt_state_is_an_error_not_a_first_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = inbox_state_path(dir.path(), "nostr_test_alias");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"not json").unwrap();
        assert!(InboxCursor::load(&path).is_err());
    }

    #[test]
    fn unreadable_state_is_an_error_not_a_first_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = inbox_state_path(dir.path(), "nostr_test_alias");
        // A directory where the file should be fails to read as a file.
        std::fs::create_dir_all(&path).unwrap();
        assert!(InboxCursor::load(&path).is_err());
    }

    #[test]
    fn stored_events_done_waits_for_every_relay() {
        let sub = SubscriptionId::new("inbox");
        let other = SubscriptionId::new("other");
        let a = RelayUrl::parse("wss://a.example.com").unwrap();
        let b = RelayUrl::parse("wss://b.example.com").unwrap();
        let mut pending: HashSet<RelayUrl> = [a.clone(), b.clone()].into_iter().collect();

        assert!(!stored_events_done(
            &mut pending,
            &sub,
            &a,
            &RelayMessage::eose(other)
        ));
        assert!(!stored_events_done(
            &mut pending,
            &sub,
            &a,
            &RelayMessage::eose(sub.clone())
        ));
        let auth = RelayMessage::closed(sub.clone(), "auth-required: sign in");
        assert!(!stored_events_done(&mut pending, &sub, &b, &auth));
        assert!(stored_events_done(
            &mut pending,
            &sub,
            &b,
            &RelayMessage::eose(sub.clone())
        ));
    }

    #[test]
    fn closed_subscription_counts_as_done() {
        let sub = SubscriptionId::new("inbox");
        let a = RelayUrl::parse("wss://a.example.com").unwrap();
        let mut pending: HashSet<RelayUrl> = [a.clone()].into_iter().collect();
        let closed = RelayMessage::closed(sub.clone(), "error: shutting down");
        assert!(stored_events_done(&mut pending, &sub, &a, &closed));
    }

    #[test]
    fn state_path_stays_inside_state_dir() {
        let ws = Path::new("/ws");
        assert_eq!(
            inbox_state_path(ws, "../x/y"),
            Path::new("/ws/state/nostr/___x_y.json")
        );
    }

    fn escaped_len(s: &str) -> usize {
        s.chars().map(json_escaped_len).sum()
    }

    /// Gift-wrap `content` as a NIP-17 rumor dated `created_at` and return
    /// what the receiver unwraps with the wrap's serialized size, or the
    /// wrap error.
    async fn wrap_and_unwrap(content: &str, created_at: u64) -> Result<(UnsignedEvent, usize)> {
        let sender = Keys::generate();
        let receiver = Keys::generate();
        let rumor = EventBuilder::private_msg_rumor(receiver.public_key(), content)
            .custom_created_at(Timestamp::from_secs(created_at))
            .build(sender.public_key());
        let wrap = EventBuilder::gift_wrap(&sender, &receiver.public_key(), rumor, []).await?;
        let rumor = UnwrappedGift::from_gift_wrap(&receiver, &wrap).await?.rumor;
        Ok((rumor, wrap.as_json().len()))
    }

    #[test]
    fn json_escaped_len_matches_serde_json() {
        let s = "a\"b\\c\nd\te\r\u{8}\u{c}\u{1}\u{1f}\u{7f}é中😀";
        let serialized = serde_json::to_string(s).unwrap();
        assert_eq!(escaped_len(s), serialized.len() - 2);
    }

    #[tokio::test]
    async fn maximal_part_gift_wraps_for_every_kind_of_char() {
        let now = Timestamp::now().as_secs();
        // Plain ASCII, two-byte escapes, six-byte escapes, four-byte chars.
        for unit in ["a", "\"", "\u{1}", "😀", "é中\n"] {
            let text = unit.repeat(3 * MAX_DM_PART_JSON_BYTES / escaped_len(unit));
            let parts = split_for_dm(&text, MAX_DM_PART_JSON_BYTES);
            assert!(parts.len() > 1, "{unit:?}");
            assert!(
                escaped_len(parts[0]) > MAX_DM_PART_JSON_BYTES - 6,
                "{unit:?}"
            );
            for part in parts {
                assert!(escaped_len(part) <= MAX_DM_PART_JSON_BYTES);
                let (rumor, wrap_len) = wrap_and_unwrap(part, now).await.unwrap();
                assert_eq!(rumor.content, part);
                assert!(wrap_len < 65_536, "{unit:?}: wrap is {wrap_len} bytes");
            }
        }
    }

    #[tokio::test]
    async fn content_past_the_next_padding_step_is_too_big() {
        let now = Timestamp::now().as_secs();
        // Unsplit, a long reply fails NIP-44 encryption of the seal.
        assert!(wrap_and_unwrap(&"a".repeat(65_000), now).await.is_err());
        assert!(wrap_and_unwrap(&"a".repeat(41_000), now).await.is_err());
        // Past the rumor's next padding step the wrap exceeds 64 KiB.
        let (_, wrap_len) = wrap_and_unwrap(&"a".repeat(28_500), now).await.unwrap();
        assert!(wrap_len > 65_536, "wrap is {wrap_len} bytes");
    }

    #[test]
    fn short_message_is_one_unchanged_part() {
        let text = "Hello\n\nthere";
        assert_eq!(split_for_dm(text, MAX_DM_PART_JSON_BYTES), vec![text]);
        let exact = "a".repeat(MAX_DM_PART_JSON_BYTES);
        assert_eq!(split_for_dm(&exact, MAX_DM_PART_JSON_BYTES).len(), 1);
        assert!(split_for_dm("", MAX_DM_PART_JSON_BYTES).is_empty());
    }

    #[test]
    fn split_prefers_paragraph_then_line_then_word() {
        assert_eq!(
            split_for_dm("aaaa bbbb\ncccc\n\ndddd", 19),
            vec!["aaaa bbbb\ncccc\n\n", "dddd"]
        );
        assert_eq!(
            split_for_dm("aaaa bbbb\ncccc dddd", 17),
            vec!["aaaa bbbb\n", "cccc dddd"]
        );
        assert_eq!(
            split_for_dm("aaaa bbbb cccc", 12),
            vec!["aaaa bbbb ", "cccc"]
        );
        // A break in the first half is skipped for a fuller part.
        assert_eq!(
            split_for_dm("a\n\nbbbbbbbbb", 8),
            vec!["a\n\nbbb", "bbbbbb"]
        );
    }

    #[test]
    fn split_never_cuts_inside_a_char() {
        for text in ["é".repeat(11), "中".repeat(11), "😀".repeat(11)] {
            let parts = split_for_dm(&text, 7);
            assert!(parts.len() > 1);
            assert_eq!(parts.concat(), text);
            for part in &parts {
                assert!(escaped_len(part) <= 7);
                assert!(!part.is_empty());
            }
        }
        // A budget below one char still makes progress.
        assert_eq!(split_for_dm("😀😀", 2), vec!["😀", "😀"]);
    }

    #[test]
    fn part_timestamps_start_now_and_rise_by_a_second() {
        let stamps: Vec<u64> = (0..4).map(|i| part_created_at(T, i)).collect();
        assert_eq!(stamps, vec![T, T + 1, T + 2, T + 3]);
        // The last allowed part stays far inside a 900 s future window.
        assert!(part_created_at(T, MAX_DM_PARTS - 1) - T < 900);
    }

    #[test]
    fn reply_over_the_part_cap_is_refused_before_sending() {
        let fits = "a".repeat(MAX_DM_PARTS * MAX_DM_PART_JSON_BYTES);
        assert_eq!(split_reply(&fits).unwrap().len(), MAX_DM_PARTS);
        let too_long = "a".repeat(MAX_DM_PARTS * MAX_DM_PART_JSON_BYTES + 1);
        assert!(split_reply(&too_long).is_err());
    }

    #[tokio::test]
    async fn failed_part_stops_the_send_without_resending_earlier_parts() {
        let mut attempts = Vec::new();
        let err = send_parts_in_order(&["one", "two", "three"], |index, part| {
            attempts.push(part);
            async move {
                if index == 1 {
                    anyhow::bail!("relay rejected");
                }
                Ok(())
            }
        })
        .await
        .unwrap_err();
        assert_eq!(attempts, vec!["one", "two"]);
        assert!(format!("{err:#}").contains("part 2 of 3"));
    }

    const REQUESTER: &str = "requester-hex";
    const PROMPT_ID: &str = "prompt-id";

    async fn approval_channel() -> NostrChannel {
        NostrChannel::new(
            &Keys::generate().secret_key().to_secret_hex(),
            vec![],
            "nostr_test_alias",
            Arc::new(|| vec!["*".into()]),
        )
        .await
        .unwrap()
    }

    fn shell_request() -> ChannelApprovalRequest {
        ChannelApprovalRequest {
            tool_name: "shell".into(),
            arguments_summary: "ls -la".into(),
            raw_arguments: None,
            position: None,
        }
    }

    type Sent = Arc<std::sync::Mutex<Vec<String>>>;

    /// A prompt sender that records each text and reports one DM part with
    /// id [`PROMPT_ID`].
    fn recording_sender(
        sent: &Sent,
    ) -> impl Fn(String) -> std::future::Ready<Result<Vec<String>>> + use<> {
        let sent = Arc::clone(sent);
        move |text| {
            sent.lock().unwrap().push(text);
            std::future::ready(Ok(vec![PROMPT_ID.to_string()]))
        }
    }

    /// A reply tagging `reply_to`, received `after` now.
    fn arrival(reply_to: &[String], after: Duration) -> Arrival<'_> {
        Arrival {
            reply_to,
            is_reply: !reply_to.is_empty(),
            received_at: tokio::time::Instant::now() + after,
        }
    }

    /// The number of some registered prompt, sent or not.
    async fn pending_number(ch: &NostrChannel) -> u64 {
        loop {
            if let Some(key) = ch.pending_approvals.lock().await.keys().next() {
                return key.parse().unwrap();
            }
            tokio::task::yield_now().await;
        }
    }

    /// Wait until `count` prompts have been sent; their numbers, lowest first.
    async fn sent_numbers(ch: &NostrChannel, count: usize) -> Vec<u64> {
        loop {
            let mut numbers: Vec<u64> = ch
                .pending_approvals
                .lock()
                .await
                .iter()
                .filter(|(_, entry)| entry.sent_at.is_some())
                .map(|(key, _)| key.parse().unwrap())
                .collect();
            if numbers.len() >= count {
                numbers.sort_unstable();
                return numbers;
            }
            tokio::task::yield_now().await;
        }
    }

    fn far_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(60)
    }

    async fn is_pending(ch: &NostrChannel, number: u64) -> bool {
        ch.pending_approvals
            .lock()
            .await
            .contains_key(&number.to_string())
    }

    /// Run one approval for [`REQUESTER`] while `answer` replies as
    /// `responder`, received `after` the prompt was sent, on a live listener;
    /// returns the decision, the reply's answer, all sent text and the
    /// prompt's number.
    async fn approve_with(
        responder: &str,
        after: Duration,
        answer: impl Fn(u64) -> (String, Vec<String>),
    ) -> (AttributedApprovalResponse, String, Vec<String>, u64) {
        let ch = approval_channel().await;
        let sent = Sent::default();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let request = shell_request();
        let (result, reply) = tokio::join!(
            ch.run_approval(REQUESTER, &request, deadline, recording_sender(&sent)),
            async {
                let number = sent_numbers(&ch, 1).await[0];
                let (text, reply_to) = answer(number);
                let reply = parse_approval_reply(&text).expect("approval-shaped reply");
                let answer = ch
                    .answer_approval_reply(responder, reply, &arrival(&reply_to, after), true)
                    .await;
                (answer, number)
            }
        );
        assert!(ch.pending_approvals.lock().await.is_empty());
        let sent = sent.lock().unwrap().clone();
        let (reply, number) = reply;
        (result.unwrap(), reply, sent, number)
    }

    fn number_required(word: &str) -> String {
        get_required_cli_string_with_args(
            "channel-nostr-approval-number-required",
            &[("word", word)],
        )
    }

    #[test]
    fn prompt_shows_tool_args_position_and_numbered_replies() {
        let mut request = shell_request();
        request.arguments_summary = "Independent delegate \"a\" from \"b\"\nls -la".into();
        request.position = Some(zeroclaw_api::channel::ApprovalPosition { index: 2, total: 3 });
        let prompt = approval_prompt(12, &request);
        for part in [
            "shell",
            "Independent delegate \"a\" from \"b\"\nls -la",
            &crate::util::approval_position_line(Some((2, 3))),
            "approve 12",
            "deny 12",
            "always 12",
        ] {
            assert!(prompt.contains(part), "{part:?} missing from {prompt:?}");
        }
        assert!(!prompt.contains("<b>") && !prompt.contains("<code>"));
    }

    #[test]
    fn approval_replies_parse_case_insensitively() {
        let numbered = |number, response| Some(ApprovalReply::Numbered { number, response });
        assert_eq!(
            parse_approval_reply("  Approve 12 "),
            numbered(12, ChannelApprovalResponse::Approve)
        );
        assert_eq!(
            parse_approval_reply("DENY #12."),
            numbered(12, ChannelApprovalResponse::Deny)
        );
        assert_eq!(
            parse_approval_reply("always 12 please"),
            numbered(12, ChannelApprovalResponse::AlwaysApprove)
        );
        assert_eq!(
            parse_approval_reply("Approve"),
            Some(ApprovalReply::Bare {
                word: "approve",
                response: ChannelApprovalResponse::Approve
            })
        );
        // Codes from earlier versions, all-digit ones included, are never
        // read as numbers.
        for (text, word) in [
            ("approve 7f3a9c", "approve"),
            ("Deny 000001", "deny"),
            ("always ab12cd.", "always"),
        ] {
            assert_eq!(
                parse_approval_reply(text),
                Some(ApprovalReply::LegacyCode { word }),
                "{text:?}"
            );
        }
        // Ordinary messages that merely start with a keyword reach the agent.
        for text in [
            "approve please",
            "always remember this",
            "12 approve",
            "approve #",
            "approve +12",
            "approve 0",
            "approve 1x",
            "approve 99999999999999999999999",
            "hi",
        ] {
            assert_eq!(parse_approval_reply(text), None, "{text:?}");
        }
    }

    #[tokio::test]
    async fn numbered_reply_resolves_each_response() {
        for (word, expected) in [
            ("approve", ChannelApprovalResponse::Approve),
            ("deny", ChannelApprovalResponse::Deny),
            ("always", ChannelApprovalResponse::AlwaysApprove),
        ] {
            for hash in ["", "#"] {
                let (result, reply, sent, number) =
                    approve_with(REQUESTER, Duration::ZERO, |number| {
                        (format!("{word} {hash}{number}"), Vec::new())
                    })
                    .await;
                assert_eq!(result.response, expected);
                assert_eq!(result.source, ApprovalSource::Operator);
                assert_eq!(reply, approval_ack(&expected, number));
                assert_eq!(sent, vec![approval_prompt(number, &shell_request())]);
            }
        }
    }

    #[tokio::test]
    async fn bare_word_replying_to_the_prompt_resolves_it() {
        // The e tag names the exact prompt, so even `always` and an
        // immediate reply resolve.
        for (word, expected) in [
            ("approve", ChannelApprovalResponse::Approve),
            ("always", ChannelApprovalResponse::AlwaysApprove),
        ] {
            let (result, reply, _, number) = approve_with(REQUESTER, Duration::ZERO, |_| {
                (word.into(), vec![PROMPT_ID.into()])
            })
            .await;
            assert_eq!(result.response, expected);
            assert_eq!(result.source, ApprovalSource::Operator);
            assert_eq!(reply, approval_ack(&expected, number));
        }
    }

    #[tokio::test]
    async fn bare_word_resolves_the_only_prompt_at_once() {
        for (word, expected) in [
            ("approve", ChannelApprovalResponse::Approve),
            ("deny", ChannelApprovalResponse::Deny),
        ] {
            let (result, reply, _, number) =
                approve_with(REQUESTER, Duration::ZERO, |_| (word.into(), Vec::new())).await;
            assert_eq!(result.response, expected);
            assert_eq!(result.source, ApprovalSource::Operator);
            assert_eq!(reply, approval_ack(&expected, number));
        }
    }

    /// With one prompt pending for [`REQUESTER`], answer `text` (no tag)
    /// received `after` its send on a listener that is `live`; returns the
    /// answer and whether the prompt is still pending.
    async fn bare_answer_to_one_prompt(text: &str, after: Duration, live: bool) -> (String, bool) {
        let ch = approval_channel().await;
        let sent = Sent::default();
        let request = shell_request();
        let waiting = ch.run_approval(REQUESTER, &request, far_deadline(), recording_sender(&sent));
        tokio::pin!(waiting);
        let number = tokio::select! {
            _ = &mut waiting => panic!("nobody answered"),
            numbers = sent_numbers(&ch, 1) => numbers[0],
        };
        let reply = parse_approval_reply(text).unwrap();
        let answer = ch
            .answer_approval_reply(REQUESTER, reply, &arrival(&[], after), live)
            .await;
        (answer, is_pending(&ch, number).await)
    }

    /// How an earlier prompt ended before the one a bare word answers.
    enum Ending {
        TimedOut,
        Withdrawn,
        Answered,
    }

    /// End a prompt to `earlier` as `ending`, then send a new prompt to
    /// [`REQUESTER`] and answer it with a bare `approve` received `after` the
    /// ending; returns the answer and whether the new prompt is still pending.
    async fn bare_approve_after(earlier: &str, ending: Ending, after: Duration) -> (String, bool) {
        let ch = approval_channel().await;
        let sent = Sent::default();
        let request = shell_request();
        match ending {
            Ending::TimedOut => {
                let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
                let result = ch
                    .run_approval(earlier, &request, deadline, recording_sender(&sent))
                    .await
                    .unwrap();
                assert_eq!(result.source, ApprovalSource::TimedOut);
            }
            Ending::Withdrawn => {
                let waiting =
                    ch.run_approval(earlier, &request, far_deadline(), recording_sender(&sent));
                tokio::select! {
                    _ = waiting => panic!("nobody answered"),
                    _ = sent_numbers(&ch, 1) => {}
                }
            }
            Ending::Answered => {
                let waiting =
                    ch.run_approval(earlier, &request, far_deadline(), recording_sender(&sent));
                let (result, ()) = tokio::join!(waiting, async {
                    let number = sent_numbers(&ch, 1).await[0];
                    let resolution = resolve_approval(
                        &ch.pending_approvals,
                        number,
                        earlier,
                        ChannelApprovalResponse::Approve,
                    )
                    .await;
                    assert_eq!(resolution, PendingApprovalResolution::Resolved);
                });
                assert_eq!(result.unwrap().source, ApprovalSource::Operator);
            }
        }
        assert!(ch.pending_approvals.lock().await.is_empty());
        let received_at = tokio::time::Instant::now() + after;
        let waiting = ch.run_approval(REQUESTER, &request, far_deadline(), recording_sender(&sent));
        tokio::pin!(waiting);
        let number = tokio::select! {
            _ = &mut waiting => panic!("nobody answered"),
            numbers = sent_numbers(&ch, 1) => numbers[0],
        };
        let arrival = Arrival {
            reply_to: &[],
            is_reply: false,
            received_at: received_at.max(tokio::time::Instant::now()),
        };
        let reply = parse_approval_reply("approve").unwrap();
        let answer = ch
            .answer_approval_reply(REQUESTER, reply, &arrival, true)
            .await;
        (answer, is_pending(&ch, number).await)
    }

    #[tokio::test]
    async fn bare_word_soon_after_an_unanswered_prompt_asks_for_the_number() {
        // A word typed for the ended prompt must not land on the new one.
        for ending in [Ending::TimedOut, Ending::Withdrawn] {
            let (answer, pending) = bare_approve_after(REQUESTER, ending, Duration::ZERO).await;
            assert_eq!(answer, number_required("approve"));
            assert!(pending);
        }
    }

    #[tokio::test]
    async fn bare_word_while_a_timeout_notice_is_sending_asks_for_the_number() {
        // Prompt 1 times out while prompt 2 waits; its notice never finishes
        // sending, yet the ending already blocks a bare word.
        let ch = approval_channel().await;
        let request = shell_request();
        let notice = approval_notice("channel-nostr-approval-timed-out", 1);
        let send = |text: String| {
            let stalls = text == notice;
            async move {
                if stalls {
                    std::future::pending::<()>().await;
                }
                Ok(vec![PROMPT_ID.to_string()])
            }
        };
        let short = tokio::time::Instant::now() + Duration::from_millis(10);
        let first = ch.run_approval(REQUESTER, &request, short, send);
        let second = ch.run_approval(REQUESTER, &request, far_deadline(), send);
        tokio::pin!(first, second);
        let only_second = async {
            loop {
                let pending = ch.pending_approvals.lock().await;
                if pending.len() == 1 && pending.get("2").is_some_and(|e| e.sent_at.is_some()) {
                    return;
                }
                drop(pending);
                tokio::task::yield_now().await;
            }
        };
        // Biased so the first prompt takes number 1.
        tokio::select! {
            biased;
            _ = &mut first => panic!("the notice stalls"),
            _ = &mut second => panic!("nobody answered"),
            () = only_second => {}
        }
        let reply = parse_approval_reply("approve").unwrap();
        assert_eq!(
            ch.answer_approval_reply(REQUESTER, reply, &arrival(&[], Duration::ZERO), true)
                .await,
            number_required("approve")
        );
        assert!(is_pending(&ch, 2).await);
    }

    #[tokio::test]
    async fn bare_word_past_the_window_after_a_timeout_resolves() {
        let after = BARE_REPLY_AFTER_TIMEOUT + Duration::from_secs(1);
        let (answer, pending) = bare_approve_after(REQUESTER, Ending::TimedOut, after).await;
        assert_eq!(answer, approval_ack(&ChannelApprovalResponse::Approve, 2));
        assert!(!pending);
    }

    #[tokio::test]
    async fn bare_word_after_an_answered_prompt_resolves() {
        let (answer, pending) =
            bare_approve_after(REQUESTER, Ending::Answered, Duration::ZERO).await;
        assert_eq!(answer, approval_ack(&ChannelApprovalResponse::Approve, 2));
        assert!(!pending);
    }

    #[tokio::test]
    async fn timeout_for_another_requester_does_not_block_a_bare_word() {
        let (answer, pending) =
            bare_approve_after("other-requester-hex", Ending::TimedOut, Duration::ZERO).await;
        assert_eq!(answer, approval_ack(&ChannelApprovalResponse::Approve, 2));
        assert!(!pending);
    }

    #[tokio::test]
    async fn bare_always_asks_for_the_number() {
        let (answer, pending) = bare_answer_to_one_prompt("always", Duration::ZERO, true).await;
        assert_eq!(answer, number_required("always"));
        assert!(pending);
    }

    #[tokio::test]
    async fn bare_word_replying_to_another_event_asks_for_the_number() {
        // A reply to an expired prompt, or to an ambiguous thread, is not a
        // new message: it must not fall back to the only pending prompt.
        let ch = approval_channel().await;
        let sent = Sent::default();
        let request = shell_request();
        let waiting = ch.run_approval(REQUESTER, &request, far_deadline(), recording_sender(&sent));
        tokio::pin!(waiting);
        let number = tokio::select! {
            _ = &mut waiting => panic!("nobody answered"),
            numbers = sent_numbers(&ch, 1) => numbers[0],
        };
        let expired_prompt = ["expired-prompt-id".to_string()];
        let replies = [
            arrival(&expired_prompt, Duration::ZERO),
            Arrival {
                reply_to: &[],
                is_reply: true,
                received_at: tokio::time::Instant::now(),
            },
        ];
        for arrival in &replies {
            let reply = parse_approval_reply("approve").unwrap();
            assert_eq!(
                ch.answer_approval_reply(REQUESTER, reply, arrival, true)
                    .await,
                number_required("approve")
            );
            assert!(is_pending(&ch, number).await);
        }
    }

    #[tokio::test]
    async fn bare_word_during_catch_up_asks_for_the_number() {
        let (answer, pending) = bare_answer_to_one_prompt("approve", Duration::ZERO, false).await;
        assert_eq!(answer, number_required("approve"));
        assert!(pending);
    }

    #[tokio::test]
    async fn bare_word_with_two_prompts_pending_asks_for_the_number() {
        let ch = approval_channel().await;
        let sent = Sent::default();
        let request = shell_request();
        let first = ch.run_approval(REQUESTER, &request, far_deadline(), recording_sender(&sent));
        let second = ch.run_approval(REQUESTER, &request, far_deadline(), recording_sender(&sent));
        tokio::pin!(first, second);
        let numbers = tokio::select! {
            _ = &mut first => panic!("nobody answered"),
            _ = &mut second => panic!("nobody answered"),
            numbers = sent_numbers(&ch, 2) => numbers,
        };
        assert_eq!(numbers, vec![1, 2]);
        let reply = parse_approval_reply("approve").unwrap();
        assert_eq!(
            ch.answer_approval_reply(REQUESTER, reply, &arrival(&[], Duration::ZERO), true)
                .await,
            number_required("approve")
        );
        assert!(is_pending(&ch, 1).await && is_pending(&ch, 2).await);
    }

    #[tokio::test]
    async fn bare_word_received_before_a_new_prompt_never_resolves_it() {
        // Catch-up after a restart delivers a bare word meant for a prompt of
        // the old process. Its receive time precedes the new prompt's send,
        // and until every relay finishes stored events the listener is not
        // live; either keeps it from resolving the new prompt.
        let ch = approval_channel().await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let mut cursor = InboxCursor::starting_at(T);
        let early = tokio::time::Instant::now();
        let sent = Sent::default();
        let request = shell_request();
        let waiting = ch.run_approval(REQUESTER, &request, far_deadline(), recording_sender(&sent));
        tokio::pin!(waiting);
        let number = tokio::select! {
            _ = &mut waiting => panic!("nobody answered"),
            numbers = sent_numbers(&ch, 1) => numbers[0],
        };
        let bare = |id: u64| ChannelMessage {
            sender: REQUESTER.into(),
            content: "approve".into(),
            timestamp: T + id,
            ..Default::default()
        };
        let replayed = [(early, true), (tokio::time::Instant::now(), false)];
        for (index, (received_at, caught_up)) in replayed.into_iter().enumerate() {
            cursor.caught_up = caught_up;
            let arrival = Arrival {
                reply_to: &[],
                is_reply: false,
                received_at,
            };
            let routed = ch
                .route_inbound(
                    &tx,
                    bare(1),
                    &arrival,
                    &mut cursor,
                    None,
                    format!("old-{index}"),
                )
                .await;
            assert_eq!(routed, Routed::Answered(number_required("approve")));
            assert!(is_pending(&ch, number).await);
        }
        assert!(rx.try_recv().is_err(), "approval reply reached the agent");

        // The same word sent live resolves it.
        cursor.mark_caught_up();
        let arrival = Arrival {
            reply_to: &[],
            is_reply: false,
            received_at: tokio::time::Instant::now(),
        };
        let routed = ch
            .route_inbound(&tx, bare(2), &arrival, &mut cursor, None, "live".into())
            .await;
        assert_eq!(
            routed,
            Routed::Answered(approval_ack(&ChannelApprovalResponse::Approve, number))
        );
        assert_eq!(
            waiting.await.unwrap().response,
            ChannelApprovalResponse::Approve
        );
    }

    #[tokio::test]
    async fn timeout_denies_as_timed_out_and_says_so() {
        let ch = approval_channel().await;
        let sent = Sent::default();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let result = ch
            .run_approval(
                REQUESTER,
                &shell_request(),
                deadline,
                recording_sender(&sent),
            )
            .await
            .unwrap();
        assert_eq!(result.response, ChannelApprovalResponse::Deny);
        assert_eq!(result.source, ApprovalSource::TimedOut);
        assert!(ch.pending_approvals.lock().await.is_empty());
        let sent = sent.lock().unwrap().clone();
        assert_eq!(
            sent,
            vec![
                approval_prompt(1, &shell_request()),
                approval_notice("channel-nostr-approval-timed-out", 1),
            ]
        );
    }

    #[tokio::test]
    async fn reply_after_timeout_is_answered_as_expired() {
        let ch = approval_channel().await;
        let sent = Sent::default();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
        ch.run_approval(
            REQUESTER,
            &shell_request(),
            deadline,
            recording_sender(&sent),
        )
        .await
        .unwrap();
        let reply = ApprovalReply::Numbered {
            number: 1,
            response: ChannelApprovalResponse::Approve,
        };
        assert_eq!(
            ch.answer_approval_reply(REQUESTER, reply, &arrival(&[], Duration::ZERO), true)
                .await,
            approval_notice("channel-nostr-approval-expired", 1)
        );
    }

    #[tokio::test]
    async fn cancelled_request_removes_its_prompt() {
        let ch = approval_channel().await;
        let sent = Sent::default();
        let request = shell_request();
        let waiting = ch.run_approval(REQUESTER, &request, far_deadline(), recording_sender(&sent));
        tokio::select! {
            _ = waiting => panic!("nobody answered"),
            _ = pending_number(&ch) => {}
        }
        assert!(ch.pending_approvals.lock().await.is_empty());
    }

    #[tokio::test]
    async fn reply_from_another_sender_never_resolves() {
        let ch = approval_channel().await;
        let sent = Sent::default();
        let request = shell_request();
        let waiting = ch.run_approval(REQUESTER, &request, far_deadline(), recording_sender(&sent));
        tokio::pin!(waiting);
        let number = tokio::select! {
            _ = &mut waiting => panic!("nobody answered"),
            numbers = sent_numbers(&ch, 1) => numbers[0],
        };
        for (text, reply_to) in [
            (format!("approve {number}"), vec![]),
            ("approve".to_string(), vec![PROMPT_ID.to_string()]),
            ("approve".to_string(), vec![]),
        ] {
            let reply = parse_approval_reply(&text).unwrap();
            let answer = ch
                .answer_approval_reply(
                    "someone-else",
                    reply,
                    &arrival(&reply_to, Duration::ZERO),
                    true,
                )
                .await;
            assert_ne!(
                answer,
                approval_ack(&ChannelApprovalResponse::Approve, number),
                "{text:?}"
            );
        }
        assert!(is_pending(&ch, number).await);
    }

    #[tokio::test]
    async fn answer_to_a_partly_sent_prompt_stands() {
        let ch = approval_channel().await;
        let pending = Arc::clone(&ch.pending_approvals);
        let send = move |_text: String| {
            let pending = Arc::clone(&pending);
            async move {
                let key = pending.lock().await.keys().next().cloned().unwrap();
                let resolution = resolve_approval(
                    &pending,
                    key.parse().unwrap(),
                    REQUESTER,
                    ChannelApprovalResponse::Approve,
                )
                .await;
                assert_eq!(resolution, PendingApprovalResolution::Resolved);
                Err::<Vec<String>, _>(anyhow::Error::msg("later part failed"))
            }
        };
        let result = ch
            .run_approval(REQUESTER, &shell_request(), far_deadline(), send)
            .await
            .unwrap();
        assert_eq!(result.response, ChannelApprovalResponse::Approve);
        assert_eq!(result.source, ApprovalSource::Operator);
    }

    #[tokio::test]
    async fn approval_numbers_persist_across_restart_and_never_repeat() {
        let dir = tempfile::tempdir().unwrap();
        let path = inbox_state_path(dir.path(), "nostr_test_alias");
        let first = approval_channel().await.with_data_dir(dir.path().into());
        assert_eq!(first.take_approval_number().unwrap(), 1);
        assert_eq!(first.take_approval_number().unwrap(), 2);

        // A listener cursor loaded before those numbers were taken does not
        // roll the saved counter back.
        let mut cursor = InboxCursor::starting_at(T);
        StateFile {
            path: &path,
            next_approval: &first.next_approval,
        }
        .save_cursor(&mut cursor)
        .unwrap();
        assert_eq!(InboxCursor::load(&path).unwrap().unwrap().next_approval, 3);

        let restarted = approval_channel().await.with_data_dir(dir.path().into());
        assert_eq!(restarted.take_approval_number().unwrap(), 3);
        let restarted_again = approval_channel().await.with_data_dir(dir.path().into());
        assert_eq!(restarted_again.take_approval_number().unwrap(), 4);
    }

    #[tokio::test]
    async fn state_file_without_a_counter_loads_and_keeps_its_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let path = inbox_state_path(dir.path(), "nostr_test_alias");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            format!(r#"{{"floor":{T},"newest":{T},"delivered":{{"aa":{T}}}}}"#),
        )
        .unwrap();
        let loaded = InboxCursor::load(&path).unwrap().unwrap();
        assert_eq!(loaded.next_approval, 0);
        assert!(!loaded.admits("aa", T));

        let ch = approval_channel().await.with_data_dir(dir.path().into());
        assert_eq!(ch.take_approval_number().unwrap(), 1);
        let saved = InboxCursor::load(&path).unwrap().unwrap();
        assert_eq!(saved.next_approval, 2);
        assert_eq!(
            (saved.floor, saved.delivered),
            (loaded.floor, loaded.delivered)
        );
    }

    #[tokio::test]
    async fn number_is_saved_before_its_prompt_is_sent() {
        let dir = tempfile::tempdir().unwrap();
        let path = inbox_state_path(dir.path(), "nostr_test_alias");
        let ch = approval_channel().await.with_data_dir(dir.path().into());
        let saved = Arc::new(std::sync::Mutex::new(Vec::new()));
        let send = {
            let saved = Arc::clone(&saved);
            move |text: String| {
                let state = InboxCursor::load(&path).unwrap().unwrap();
                saved.lock().unwrap().push((text, state.next_approval));
                std::future::ready(Ok(vec![PROMPT_ID.to_string()]))
            }
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
        ch.run_approval(REQUESTER, &shell_request(), deadline, send)
            .await
            .unwrap();
        let saved = saved.lock().unwrap().clone();
        assert_eq!(saved[0], (approval_prompt(1, &shell_request()), 2));
    }

    #[test]
    fn only_a_single_e_tag_names_the_replied_prompt() {
        let root = EventId::all_zeros();
        let parent = EventId::from_byte_array([1; 32]);
        let one = Tags::from_list(vec![Tag::event(parent)]);
        assert_eq!(reply_targets(&one), vec![parent.to_hex()]);
        let two = Tags::from_list(vec![Tag::event(root), Tag::event(parent)]);
        assert!(reply_targets(&two).is_empty());
        assert!(reply_targets(&Tags::new()).is_empty());
    }

    #[tokio::test]
    async fn caught_up_reply_with_a_used_number_is_answered_not_forwarded() {
        // After a restart, catch-up can deliver an approval reply whose prompt
        // died with the old process.
        let ch = approval_channel().await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let mut cursor = InboxCursor::starting_at(T);
        let now = arrival(&[], Duration::ZERO);
        let msg = ChannelMessage {
            sender: REQUESTER.into(),
            content: "approve 7".into(),
            timestamp: T + 5,
            ..Default::default()
        };
        let routed = ch
            .route_inbound(&tx, msg, &now, &mut cursor, None, "reply-id".into())
            .await;
        assert_eq!(
            routed,
            Routed::Answered(approval_notice("channel-nostr-approval-expired", 7))
        );
        assert!(rx.try_recv().is_err(), "approval reply reached the agent");
        assert!(!cursor.admits("reply-id", T + 5), "reply not recorded");

        // A reply with a code from before an upgrade is answered too.
        let legacy = ChannelMessage {
            sender: REQUESTER.into(),
            content: "approve 000001".into(),
            timestamp: T + 5,
            ..Default::default()
        };
        let routed = ch
            .route_inbound(&tx, legacy, &now, &mut cursor, None, "legacy-id".into())
            .await;
        assert_eq!(routed, Routed::Answered(number_required("approve")));
        assert!(rx.try_recv().is_err(), "legacy reply reached the agent");

        // A bare word is answered too, and an ordinary message is forwarded.
        let bare = ChannelMessage {
            sender: REQUESTER.into(),
            content: "deny".into(),
            timestamp: T + 6,
            ..Default::default()
        };
        let routed = ch
            .route_inbound(&tx, bare, &now, &mut cursor, None, "bare-id".into())
            .await;
        assert!(matches!(routed, Routed::Answered(_)));
        assert!(rx.try_recv().is_err());
        let normal = ChannelMessage {
            sender: REQUESTER.into(),
            content: "approve please".into(),
            timestamp: T + 7,
            ..Default::default()
        };
        let routed = ch
            .route_inbound(&tx, normal, &now, &mut cursor, None, "normal-id".into())
            .await;
        assert_eq!(routed, Routed::Dispatched);
        assert_eq!(rx.try_recv().unwrap().content, "approve please");
    }

    #[test]
    fn part_rejected_by_every_relay_is_an_error() {
        let relay = RelayUrl::parse("wss://a.example.com").unwrap();
        let mut output = Output {
            val: (),
            success: HashSet::new(),
            failed: HashMap::from([(relay.clone(), "too large".to_string())]),
        };
        assert!(require_accepted(&output).is_err());
        output.success.insert(relay);
        assert!(require_accepted(&output).is_ok());
    }

    /// Serve one connection as a NIP-42 relay: refuse REQ and EVENT with
    /// `auth-required:` until a valid kind 22242 event signs the challenge,
    /// which is sent on the first refused REQ. Once authenticated, serve the
    /// `stored` events that tag the authenticated key, then EOSE, and keep
    /// accepted EVENTs in `published`.
    async fn serve_auth_relay(
        stream: tokio::net::TcpStream,
        stored: Arc<Vec<Event>>,
        published: Arc<std::sync::Mutex<Vec<Event>>>,
    ) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;

        const CHALLENGE: &str = "test-challenge";
        let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
            return;
        };
        let (mut sink, mut source) = ws.split();
        let mut challenged = false;
        let mut authed: Option<PublicKey> = None;
        while let Some(Ok(frame)) = source.next().await {
            let Message::Text(text) = frame else {
                continue;
            };
            let msg: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
            let mut replies = Vec::new();
            match msg[0].as_str() {
                Some("AUTH") => {
                    let event = Event::from_json(msg[1].to_string()).unwrap();
                    let signs_challenge = event.kind == Kind::Authentication
                        && event.verify().is_ok()
                        && event
                            .tags
                            .iter()
                            .any(|t| t.as_slice() == ["challenge", CHALLENGE].as_slice());
                    if signs_challenge {
                        authed = Some(event.pubkey);
                    }
                    replies.push(serde_json::json!(["OK", event.id, signs_challenge, ""]));
                }
                Some("REQ") => {
                    let sub = &msg[1];
                    match authed {
                        None => {
                            replies.push(serde_json::json!([
                                "CLOSED",
                                sub,
                                "auth-required: sign in"
                            ]));
                            if !challenged {
                                challenged = true;
                                replies.push(serde_json::json!(["AUTH", CHALLENGE]));
                            }
                        }
                        Some(pk) => {
                            for event in stored.iter() {
                                if event.tags.public_keys().any(|p| *p == pk) {
                                    replies.push(serde_json::json!(["EVENT", sub, event]));
                                }
                            }
                            replies.push(serde_json::json!(["EOSE", sub]));
                        }
                    }
                }
                Some("EVENT") => {
                    let event = Event::from_json(msg[1].to_string()).unwrap();
                    let accepted = authed.is_some();
                    let reason = if accepted {
                        ""
                    } else {
                        "auth-required: sign in"
                    };
                    if accepted {
                        published.lock().unwrap().push(event.clone());
                    }
                    replies.push(serde_json::json!(["OK", event.id, accepted, reason]));
                }
                _ => {}
            }
            for reply in replies {
                if sink.send(Message::text(reply.to_string())).await.is_err() {
                    return;
                }
            }
        }
    }

    /// Start a NIP-42 relay on localhost; returns its URL and the events it
    /// accepted.
    async fn spawn_auth_relay(stored: Vec<Event>) -> (String, Arc<std::sync::Mutex<Vec<Event>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let stored = Arc::new(stored);
        let published = Arc::new(std::sync::Mutex::new(Vec::new()));
        let accepted = Arc::clone(&published);
        ::zeroclaw_spawn::spawn!(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let connection =
                    serve_auth_relay(stream, Arc::clone(&stored), Arc::clone(&accepted));
                ::zeroclaw_spawn::spawn!(connection);
            }
        });
        (url, published)
    }

    #[test]
    fn inbox_relay_list_tags_each_relay_with_empty_content() {
        let keys = Keys::generate();
        let a = RelayUrl::parse("wss://a.example").unwrap();
        let b = RelayUrl::parse("wss://b.example").unwrap();
        let event = inbox_relays_event([a.clone(), b.clone()])
            .sign_with_keys(&keys)
            .unwrap();
        assert_eq!(event.kind.as_u16(), 10050);
        assert!(event.content.is_empty());
        let listed: Vec<&RelayUrl> = nip17::extract_relay_list(&event).collect();
        assert_eq!(listed, vec![&a, &b]);
    }

    #[tokio::test]
    async fn auth_relay_delivers_dm_and_takes_relay_list_after_auth() {
        let bot = Keys::generate();
        let sender = Keys::generate();
        // Dated after listen start, which a first start does not skip.
        let sent_at = Timestamp::from_secs(Timestamp::now().as_secs() + 60);
        let rumor = EventBuilder::private_msg_rumor(bot.public_key(), "hello")
            .custom_created_at(sent_at)
            .build(sender.public_key());
        let wrap = EventBuilder::gift_wrap(&sender, &bot.public_key(), rumor, [])
            .await
            .unwrap();
        let (url, published) = spawn_auth_relay(vec![wrap]).await;

        let ch = Arc::new(
            NostrChannel::new(
                &bot.secret_key().to_secret_hex(),
                vec![url.clone()],
                "nostr_test_alias",
                Arc::new(|| vec!["*".to_string()]),
            )
            .await
            .unwrap(),
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let listener = ::zeroclaw_spawn::spawn!({
            let ch = Arc::clone(&ch);
            async move { ch.listen(tx).await }
        });

        let msg = tokio::time::timeout(Duration::from_secs(15), rx.recv())
            .await
            .expect("no DM within 15 s")
            .expect("listener stopped");
        assert_eq!(msg.content, "hello");
        assert_eq!(msg.sender, sender.public_key().to_hex());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let list = loop {
            if let Some(event) = published.lock().unwrap().first().cloned() {
                break event;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no relay list within 15 s"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(list.kind, Kind::InboxRelays);
        assert_eq!(list.pubkey, bot.public_key());
        let listed: Vec<&RelayUrl> = nip17::extract_relay_list(&list).collect();
        assert_eq!(listed, vec![&RelayUrl::parse(&url).unwrap()]);
        listener.abort();
    }
}
