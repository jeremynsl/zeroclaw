# Social Channels

Broadcast / social-feed integrations. These differ from chat channels in two ways: messages are typically public, and the agent often acts as a poster rather than a bidirectional responder.

> **Build note:** Social channels are **not included** in the lean default build. To use them, build with `--features channels-full` (all channels) or the specific feature flag (e.g. `--features channel-twitter`). Prebuilt binaries do not include these channels by default. See [Channels → Overview](./overview.md) for the full build-options table.

## Twitch

Twitch chat is a [plugin channel](./overview.md#plugin-channels): install the
`twitch` package from the plugin registry instead of building it in. See the
[`twitch` plugin guide](https://github.com/zeroclaw-labs/zeroclaw-plugins/tree/main/plugins/twitch) for the token, configuration, rate
limits, and moving a former `[channels.twitch.<alias>]` instance.

## Bluesky (AT Protocol)

{{#peer-group bluesky}}

- **Auth:** Bluesky app-password (not your real password). Create one in settings.
- **Inbound:** `mention` and `reply` notifications, from peers only.
- **Outbound:** 300-character posts; longer responses auto-thread.
- **Protocol:** AT Protocol via the `atrium-api` crate.

A peer entry may be either the handle or the DID. Prefer the DID if you want the
entry to survive the account renaming itself.

Each poll walks the unread notifications to the end before delivering any of
them, so a failure part-way through the walk delivers nothing and retries the
whole range on the next poll. That trades a short delay for not re-delivering
the pages that did arrive: a notification the agent has already answered is
worse than one it answers five seconds late.

## Nostr

{{#peer-group nostr}}

- **Auth:** raw private key (`nsec` bech32 or hex).
- **Inbound:** kind-1 (text), kind-4 (DM, NIP-04), and kind-1059 (gift-wrap, NIP-17).
- **Outbound:** same kinds. Zap handling is experimental.
- **Relays:** the agent connects to all listed relays; use 3–5 for reliability. If `relays` is omitted, ZeroClaw connects to a built-in set of popular public relays.
- **Restarts:** DMs sent while the channel was stopped are answered when it starts again. The channel keeps its inbox position in `<data_dir>/state/nostr/<alias>.json`; the first start without that file skips older history.
- **Long replies:** a reply too large for one encrypted DM is sent as up to 60 DMs, each dated one second after the one before so clients show them in order; a longer reply is refused before any part is sent.
- **DM inbox list and auth:** each start publishes the bot's kind 10050 DM relay list, naming the configured relays, to those relays, so NIP-17 clients know where to send DMs; a relay that refuses it is retried every 30 seconds, up to 10 times. The channel answers NIP-42 auth challenges, so relays that serve DMs only to an authenticated recipient deliver them.
- **Tool approvals:** the agent DMs the requester a numbered prompt; reply `approve 12`, `deny 12` or `always 12` (`#12` also works), or reply to the prompt itself with the bare word. Numbers come from a counter saved in the channel's state file before each prompt is sent, so they never repeat across restarts. A bare `approve` or `deny` sent as a new message works only when exactly one prompt is waiting for you, the bot finished sending it, every relay finished sending the DMs stored while the channel was stopped, and no earlier prompt to you timed out or was withdrawn in the 30 seconds before your reply arrived; a bare `always` sent as a new message always needs the number. Otherwise the channel asks for the number, and names it when one prompt is waiting for you. Unanswered prompts are denied after `approval_timeout_secs` (default 300). A numbered reply to a prompt that expired or died with a restart is answered as expired; no approval reply is ever passed to the agent.

## Twitter / X

{{#peer-group twitter}}

- **Auth:** Twitter API v2 OAuth 2.0 Bearer Token only.
- **Inbound:** mentions via the Filtered Stream endpoint.
- **Outbound:** posts, replies, threads.
- **Caveat:** the free tier is rate-limited to the point of near-uselessness. Budget accordingly.

## Reddit

{{#peer-group reddit}}

- **Auth:** OAuth 2.0 with a refresh token. Generate one with a script-type Reddit app and the `password` or `code` flow.
- **Inbound:** the unread inbox, which is mentions, comment replies and DMs. Every item must come from a peer.
- **Outbound:** posts, comments, private messages.

`subreddits` narrows *where* an item may come from; the peer set decides *who*
may send one. Both apply, and neither substitutes for the other. A DM carries no
subreddit, so `subreddits` cannot filter it and the peer set is the only gate.

---

## Operating social channels safely

Bots on public social networks attract adversarial input. Two precautions:

1. **Restrict who the agent will respond to.** Gate inbound senders with a peer group (per channel, above): an empty peer set denies everyone, `["*"]` accepts anyone. This applies to every social channel, so an enabled channel with no peer group configured answers no one until you populate it.
2. **Keep autonomy level at `Supervised` or lower.** A public-facing agent in `Full` autonomy is effectively a public shell. For public-facing channels, restrict the tool surface in the global tool-policy config rather than expecting per-channel `tools_allow` (no such per-channel field exists).

## Rate limits

Rate-limit handling differs by channel. If you hit persistent rate-limiting, throttle the agent's posting cadence at the source rather than relying on per-channel streaming knobs (none of these channels expose draft-update intervals; their schema is intentionally minimal).
