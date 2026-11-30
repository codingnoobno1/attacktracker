# Connecting a Full T-Pot CE Server to Sentinel-Map

If you are running **Telekom Security T-Pot** on an Azure VM or local Linux server, you can stream live T-Pot telemetry (Cowrie, Dionaea, Honeytrap, Suricata, Tanner) directly into Sentinel-Map in 2 minutes.

## Option A: Run the Lightweight Forwarder on Your T-Pot Host
T-Pot stores Cowrie JSON logs at `/data/cowrie/log/cowrie.json`.

```bash
export COWRIE_LOG_PATH=/data/cowrie/log/cowrie.json
export BACKEND_INGEST_URL=http://<YOUR_SENTINEL_MAP_IP>:8000/api/ingest
python3 forwarder.py
```

## Option B: Forward via Logstash HTTP Output (All T-Pot Honeypots)
In T-Pot's Logstash output config, add an HTTP output block targeting Sentinel-Map:

```ruby
output {
  http {
    url => "http://<YOUR_SENTINEL_MAP_IP>:8000/api/ingest"
    http_method => "post"
    format => "json"
    mapping => {
      "src_ip" => "%{src_ip}"
      "honeypot" => "T-Pot"
      "protocol" => "%{protocol}"
      "command" => "%{input}"
      "http_path" => "%{url}"
      "source_mode" => "LIVE"
    }
  }
}
```

## Important Safety Note
Always restrict your Terraform attack-simulation runners to target **only your own honeypot IP** (`honeypot_target_ip`). Never aim `siege` or `curl` load generators at third-party servers.
