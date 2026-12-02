# MailMaster Optional Wake-Only Push Companion (Mailcow + UnifiedPush)

MailMaster works out-of-the-box on both PC (persistent IMAP `IDLE`) and Android (periodic/foreground sync) with **zero server modifications**.

For near-instant mobile push notifications on Android with **zero email metadata leaking to Google FCM or third-party relays**, you can optionally pair your Mailcow server with a self-hosted **UnifiedPush** distributor (such as `ntfy`) using an upgrade-safe Dovecot `mail_lua` hook (`data/conf/dovecot/extra.conf`):

1. **Zero Metadata Exposure:** The push payload contains only `{"event":"wake","account_hash":"<sha256>"}`. No sender, subject, or snippet ever leaves your Mailcow server.
2. **Client-Side Encrypted Sync:** When Android receives the UnifiedPush wake ping, MailMaster opens a direct TLS 1.3 IMAPS connection to `mail.xtremission.com:993`, fetches and scans the new mail inside the Rust security engine, and renders the local notification from the encrypted SQLCipher vault.
3. **Upgrade-Safe Mailcow Policy:** All server configuration lives strictly under Mailcow's `data/conf/dovecot/extra.conf` and `docker-compose.override.yml` — never modifying tracked Mailcow repository files.
