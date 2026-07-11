# M1 manual tamper demo

1. Create `awsgw.yaml`:

   ```yaml
   data_dir: .agentgate
   log_level: info
   ```

2. Start the stub server, then stop it with Ctrl-C:

   ```sh
   go run ./cmd/agentgate serve
   ```

3. Verify the fresh chain:

   ```sh
   go run ./cmd/agentgate audit verify
   ```

4. Change one stored payload with SQLite, then verify again:

   ```sh
   sqlite3 .agentgate/awsgw.db "UPDATE audit_events SET payload = json_set(payload, '$.tampered', true) WHERE seq = 1"
   go run ./cmd/agentgate audit verify
   ```

The verifier should report `payload_digest mismatch` at the changed sequence.
