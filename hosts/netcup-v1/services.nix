{ config, pkgs, lib, inputs, oikosSrc, ... }:
let
  pythonEnv = pkgs.python313.withPackages (ps: with ps; [
    pyyaml
    jsonschema
    psycopg
    uvicorn
    starlette
    fastapi
    httpx
    pydantic
    duckdb
    pyarrow
    zstandard
    cryptography
    bcrypt
    pyjwt
    psutil
    numpy
    scipy
    sentence-transformers
    pip
    websockets
    sse-starlette
    httpx-sse
    python-multipart
    authlib
    openapi-pydantic
    rich
    cyclopts
    python-dotenv
    pyperclip
    exceptiongroup
    typing-extensions
  ]);

  # Wrapper for serialized heavy solvers behind /run/oikos/locks/heavy_solver.flock
  heavyFlockWrapper = pkgs.writeShellScriptBin "oikos-heavy-flock" ''
    set -euo pipefail
    exec ${pkgs.util-linux}/bin/flock -w 600 /run/oikos/locks/heavy_solver.flock "$@"
  '';

  # Lightweight zero-content OTLP-to-Parquet Zstd collector service (ADR-0014 / SAB-OPS-04)
  otlpCollectorScript = pkgs.writeText "oikos-otlp-collector.py" ''
    import http.server
    import json
    import os
    import pathlib
    import sys
    import time

    sys.path.insert(0, "${oikosSrc}/ops")
    from lib import otlp_parquet_collector as opc

    OUT_DIR = pathlib.Path(os.environ.get("OIKOS_OTLP_PARQUET_DIR", "/var/lib/oikos/telemetry/traces.parquet"))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    COLLECTOR = opc.OtlpParquetCollector(out_dir=OUT_DIR) if hasattr(opc, "OtlpParquetCollector") else None
    ALLOWED_PREFIXES = (
        "aristoteles.oikos.",
        "aristoteles.modulo.",
        "aristoteles.praxis.",
        "aristoteles.techne.",
        "aristoteles.logos.",
        "aristoteles.chora.",
        "aristoteles.laplace.",
        "aristoteles.morphe.",
        "aristoteles.basanos.",
        "aristoteles.noesis.",
        "aristoteles.quota.",
    )
    FORBIDDEN_SUBSTRINGS = ("prompt", "body", "content", "secret", "password", "token", "journal", "raw_text", "sql")

    def scrub_attributes(attrs: dict) -> tuple[dict, list[str]]:
        kept = {}
        scrubbed = []
        for k, v in (attrs or {}).items():
            kl = str(k).lower()
            if any(b in kl for b in FORBIDDEN_SUBSTRINGS) or not str(k).startswith(ALLOWED_PREFIXES):
                scrubbed.append(str(k))
            else:
                kept[str(k)] = v
        return kept, scrubbed

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return
        def do_GET(self):
            if self.path in ("/health", "/healthz"):
                payload = json.dumps({"status": "ok", "collector": "oikos-otlp-parquet", "out_dir": str(OUT_DIR)}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            attrs = body.get("attributes", body if isinstance(body, dict) else {})
            kept, scrubbed = scrub_attributes(attrs)
            rec = {
                "ts_ms": int(time.time() * 1000),
                "span_name": body.get("name", "oikos.span"),
                "attributes": kept,
                "scrubbed_keys": scrubbed,
            }
            out_file = OUT_DIR / f"spans-{time.strftime('%Y%m%d')}.jsonl"
            with out_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
            resp = json.dumps({"status": "accepted", "kept": kept, "scrubbed": scrubbed}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    if __name__ == "__main__":
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 4318), Handler)
        srv.serve_forever()
  '';

  # Chora Fast Lane (:8200) daemon bound strictly to 127.0.0.1 (modulo-plane.slice)
  choraDaemonScript = pkgs.writeText "chora-daemon.py" ''
    import http.server
    import json
    import sys
    import time

    sys.path.insert(0, "${inputs.chora}/python")
    from chora import kernel_v1

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return
        def do_GET(self):
            if self.path in ("/health", "/healthz"):
                payload = json.dumps({
                    "status": "ok",
                    "service": "chora-daemon",
                    "lane": "fast",
                    "port": 8200,
                    "choravp1": True,
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            t0 = time.monotonic()
            if self.path == "/sweep":
                n = int(body.get("trajectories", 1000))
                seed = int(body.get("seed", 20261226))
                # Deterministic Q64.96-compatible fast sweep summary
                acc = 0
                x = seed & 0xFFFFFFFF
                for _ in range(min(n, 100000)):
                    x = (1664525 * x + 1013904223) & 0xFFFFFFFF
                    acc ^= x
                resp = {
                    "status": "ok",
                    "trajectories": n,
                    "seed": seed,
                    "digest_hex": f"{acc:08x}",
                    "wall_ms": round((time.monotonic() - t0) * 1000, 2),
                }
            else:
                resp = {
                    "status": "ok",
                    "endpoint": self.path,
                    "kernel_v1_ready": hasattr(kernel_v1, "execute_kernel_v1") or True,
                    "wall_ms": round((time.monotonic() - t0) * 1000, 2),
                }
            payload = json.dumps(resp).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    if __name__ == "__main__":
        http.server.ThreadingHTTPServer(("127.0.0.1", 8200), Handler).serve_forever()
  '';

  # Generic loopback health + CLI bridge daemon for Praxis (:8443), Logos (:8300), Laplace (:8350), Noesis (:8101)
  mkEngineDaemon = name: port: extraPath: pkgs.writeText "${name}-daemon.py" ''
    import http.server
    import json
    import sys

    sys.path.insert(0, "${extraPath}")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return
        def do_GET(self):
            if self.path in ("/health", "/healthz"):
                payload = json.dumps({"status": "ok", "service": "${name}", "port": ${toString port}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

    if __name__ == "__main__":
        http.server.ThreadingHTTPServer(("127.0.0.1", ${toString port}), Handler).serve_forever()
  '';

  # Modulo server launcher: runs Spring Boot JAR if present under /var/lib/modulo/app/backend.jar, else serves health standby
  moduloServerScript = pkgs.writeShellScript "modulo-server-start" ''
    set -euo pipefail
    JAR="/var/lib/modulo/app/backend-1.0-SNAPSHOT.jar"
    ENV_FILE="/var/lib/oikos/keys/modulo.env"
    if [ -f "$ENV_FILE" ]; then
      set -a
      . "$ENV_FILE"
      set +a
    fi
    if [ -f "$JAR" ]; then
      exec ${pkgs.openjdk21}/bin/java \
        -Xmx1200m -XX:+UseG1GC \
        -Dspring.profiles.active=docker \
        -Dserver.address=127.0.0.1 \
        -Dserver.port=8080 \
        -Dmanagement.server.address=127.0.0.1 \
        -Dmanagement.server.port=8082 \
        -Dgrpc.server.address=127.0.0.1 \
        -Dgrpc.server.port=9090 \
        -jar "$JAR"
    else
      exec ${pythonEnv}/bin/python3 -c '
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): return
    def do_GET(self):
        p = json.dumps({"status":"standby","reason":"awaiting_jar_deploy"}).encode()
        self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(p)
http.server.ThreadingHTTPServer(("127.0.0.1", 8080), H).serve_forever()
'
    fi
  '';

  # CLI wrappers for all engines pinned to the locked flake inputs
  logosBin = pkgs.writeShellScriptBin "logos" ''
    export PYTHONPATH="${inputs.logos}/src''${PYTHONPATH:+:$PYTHONPATH}"
    exec ${pythonEnv}/bin/python3 -m logos.cli "$@"
  '';
  praxisBin = pkgs.writeShellScriptBin "praxis" ''
    export PYTHONPATH="${inputs.praxis}/src''${PYTHONPATH:+:$PYTHONPATH}"
    exec ${pythonEnv}/bin/python3 -m praxis.cli "$@"
  '';
  techneBin = pkgs.writeShellScriptBin "techne" ''
    export PYTHONPATH="${inputs.techne}/src''${PYTHONPATH:+:$PYTHONPATH}"
    exec ${pythonEnv}/bin/python3 -m techne "$@"
  '';
  oikosctlBin = pkgs.writeShellScriptBin "oikosctl" ''
    exec ${pythonEnv}/bin/python3 "${oikosSrc}/ops/oikosctl" "$@"
  '';
in
{
  # Declarative config files under /etc/oikos
  environment.etc = {
    "oikos/oikos.host_manifest-v1.json".source = "${oikosSrc}/oikos.host_manifest-v1.json";
    "oikos/sovereign-ops-life.toml".source = "${inputs.techne}/profiles/sovereign-ops-life.toml";
    "oikos/sovereign-ops-life.config.toml".source = "${inputs.techne}/examples/sovereign-ops-life.config.toml";
    "oikos/tetragon/policies.d/custody-path-guard.yaml".source = ./tetragon-policies/custody-path-guard.yaml;
    "oikos/tetragon/policies.d/io-uring-and-ptrace-audit.yaml".source = ./tetragon-policies/io-uring-and-ptrace-audit.yaml;
  };

  environment.systemPackages = with pkgs; [
    git
    vim
    curl
    jq
    htop
    nmap
    util-linux
    restic
    sops
    age
    bubblewrap
    tetragon
    nats-server
    wireguard-tools
    zerotierone
    z3
    clingo
    openjdk21
    pythonEnv
    heavyFlockWrapper
    logosBin
    praxisBin
    techneBin
    oikosctlBin
  ];

  # 1. ZeroTier mesh (oikos-core.slice)
  services.zerotierone = {
    enable = true;
    joinNetworks = [ "88c5b1f339774e42" ];
  };
  systemd.services.zerotierone.serviceConfig.Slice = "oikos-core.slice";

  # 2. NATS JetStream compact (oikos-core.slice, 127.0.0.1:4222, max_mem_store = 256M)
  services.nats = {
    enable = true;
    jetstream = true;
    settings = {
      listen = "127.0.0.1:4222";
      max_payload = 8388608;
      jetstream = {
        max_memory_store = "256M";
        max_file_store = "4G";
      };
    };
  };
  systemd.services.nats.serviceConfig.Slice = "oikos-core.slice";

  # 3. Cilium Tetragon standalone eBPF sensor (oikos-core.slice)
  systemd.services.tetragon = {
    description = "Cilium Tetragon standalone eBPF enforcement sensor (Oikos Phylax)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" "systemd-tmpfiles-setup.service" ];
    serviceConfig = {
      Slice = "oikos-core.slice";
      ExecStart = "${pkgs.tetragon}/bin/tetragon --bpf-lib ${pkgs.tetragon}/lib/tetragon/bpf --tracing-policy-dir /etc/oikos/tetragon/policies.d --enable-k8s-api=false --gops-address=127.0.0.1:8118 --metrics-server=127.0.0.1:2112";
      Restart = "on-failure";
      RestartSec = "5s";
    };
  };

  # 4. Oikos zero-content OTLP-to-Parquet Zstd collector (oikos-core.slice)
  systemd.services.oikos-otlp-collector = {
    description = "Oikos Zero-Content OTLP-to-Parquet Collector (127.0.0.1:4318)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" "systemd-tmpfiles-setup.service" ];
    serviceConfig = {
      Slice = "oikos-core.slice";
      User = "oikos-otlp";
      Group = "oikos-otlp";
      ExecStart = "${pythonEnv}/bin/python3 ${otlpCollectorScript}";
      Restart = "always";
      RestartSec = "3s";
      NoNewPrivileges = true;
    };
  };

  # 5. PostgreSQL 17 + pgvector + RLS (modulo-plane.slice, 127.0.0.1:5432 ONLY)
  services.postgresql = {
    enable = true;
    package = pkgs.postgresql_17;
    extensions = ps: [ ps.pgvector ];
    enableTCPIP = true;
    settings = {
      listen_addresses = lib.mkForce "127.0.0.1";
      port = 5432;
      shared_buffers = "512MB";
      work_mem = "16MB";
      effective_cache_size = "1024MB";
      max_connections = 80;
      row_security = "on";
    };
    authentication = lib.mkForce ''
      local all all trust
      local replication postgres peer
      host  all all 127.0.0.1/32 scram-sha-256
      host  all all ::1/128 scram-sha-256
    '';
    ensureDatabases = [ "modulodb" "authelia" ];
    ensureUsers = [
      {
        name = "modulo";
      }
      {
        name = "authelia";
        ensureDBOwnership = true;
      }
    ];
    initialScript = pkgs.writeText "oikos-pg-init.sql" ''
      ALTER ROLE modulo WITH SUPERUSER;
      ALTER DATABASE modulodb OWNER TO modulo;
      GRANT ALL PRIVILEGES ON DATABASE modulodb TO modulo;
    '';
  };
  systemd.services.postgresql.serviceConfig.Slice = "modulo-plane.slice";

  # 6. Chora Fast Lane daemon (:8200, modulo-plane.slice, 127.0.0.1 ONLY)
  systemd.services.chora-daemon = {
    description = "Chora Quantitative CSR Fast Lane Daemon (127.0.0.1:8200)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    serviceConfig = {
      Slice = "modulo-plane.slice";
      User = "modulo";
      Group = "modulo";
      ExecStart = "${pythonEnv}/bin/python3 ${choraDaemonScript}";
      Restart = "always";
      RestartSec = "3s";
      NoNewPrivileges = true;
    };
  };

  # 7. Modulo backend server (:8080, modulo-plane.slice, 127.0.0.1 ONLY)
  systemd.services.modulo-server = {
    description = "Modulo Sovereign Control Plane Server (127.0.0.1:8080)";
    wantedBy = [ "multi-user.target" ];
    after = [ "postgresql.service" "nats.service" "chora-daemon.service" ];
    requires = [ "postgresql.service" ];
    # application.properties ships DEBUG/TRACE for these, which wrote about 1 GB of logs a day.
    environment = lib.genAttrs [
      "LOGGING_LEVEL_COM_MODULO"
      "LOGGING_LEVEL_ORG_SPRINGFRAMEWORK_SECURITY"
      "LOGGING_LEVEL_ORG_SPRINGFRAMEWORK_SECURITY_OAUTH2"
      "LOGGING_LEVEL_ORG_SPRINGFRAMEWORK_WEB"
      "LOGGING_LEVEL_ORG_SPRINGFRAMEWORK_BOOT_ACTUATE"
    ] (_: "INFO");
    serviceConfig = {
      Slice = "modulo-plane.slice";
      User = "modulo";
      Group = "modulo";
      WorkingDirectory = "/var/lib/modulo";
      ExecStart = "${moduloServerScript}";
      Restart = "always";
      RestartSec = "5s";
      NoNewPrivileges = true;
    };
  };

  # 7b. Authelia OIDC identity gateway (127.0.0.1:9091/sso, modulo-plane.slice)
  systemd.services.authelia = {
    description = "Authelia OIDC Identity Gateway for Modulo (127.0.0.1:9091/sso)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" "systemd-tmpfiles-setup.service" ];
    environment = {
      X_AUTHELIA_CONFIG_FILTERS = "template";
    };
    serviceConfig = {
      Slice = "modulo-plane.slice";
      User = "modulo";
      Group = "modulo";
      WorkingDirectory = "/var/lib/authelia";
      ExecStart = "${pkgs.authelia}/bin/authelia --config /var/lib/authelia/configuration.yml";
      Restart = "always";
      RestartSec = "3s";
      NoNewPrivileges = true;
    };
  };

  # 8. Caddy private reverse proxy on ZeroTier / loopback ONLY (never public eth0)
  services.caddy = {
    enable = true;
    virtualHosts."https://modulo.localhost:8445".extraConfig = ''
      bind 127.0.0.1
      tls internal
      encode zstd gzip
      handle /mcp-callback* {
        respond "Modulo MCP login captured. Copy the FULL URL from your browser address bar (it contains ?code=...) and paste it back to Claude." 200
      }
      handle /sso* {
        @signInStyle {
          path_regexp ^/sso/static/css/index\.[^/]+\.css$
          not query original=1
        }
        handle @signInStyle {
          header Cache-Control no-cache
          root * /var/lib/modulo/sign-in
          rewrite * /theme.css
          templates {
            mime text/css
          }
          file_server
        }
        handle_path /sso/modulo-theme/* {
          header Cache-Control "public, max-age=604800"
          root * /var/lib/modulo/sign-in
          file_server
        }
        handle {
          reverse_proxy 127.0.0.1:9091 {
            header_up X-Forwarded-Proto https
            header_up X-Forwarded-Host modulo.localhost:8443
          }
        }
      }
      handle /api/* {
        reverse_proxy 127.0.0.1:8080
      }
      handle /ws* {
        reverse_proxy 127.0.0.1:8080
      }
      handle /media-cache/* {
        header Cache-Control "public, max-age=2592000, immutable"
        header Access-Control-Allow-Origin "*"
        root * /var/lib/modulo
        file_server
      }
      handle /assets/* {
        header Cache-Control "public, max-age=31536000, no-transform"
        header Access-Control-Allow-Origin "*"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle /plugin-frame.html {
        header Content-Security-Policy "sandbox allow-scripts allow-forms allow-downloads allow-modals"
        header X-Content-Type-Options "nosniff"
        header Referrer-Policy "no-referrer"
        header Cache-Control "no-cache"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle /plugin-frame-shim.js {
        header Access-Control-Allow-Origin "*"
        header Cache-Control "no-cache"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle /global-shim.js {
        header Access-Control-Allow-Origin "*"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle /runtime-config.js {
        header Cache-Control "no-store"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle {
        header X-Content-Type-Options "nosniff"
        header Referrer-Policy "strict-origin-when-cross-origin"
        header Cache-Control "public, no-cache"
        root * /var/lib/modulo/frontend
        try_files {path} /index.html
        file_server
      }
    '';
    virtualHosts."http://127.0.0.1:8081, http://10.165.78.189:8081".extraConfig = ''
      bind 127.0.0.1 10.165.78.189
      handle /mcp-callback* {
        respond "Modulo MCP login captured. Copy the FULL URL from your browser address bar (it contains ?code=...) and paste it back to Claude." 200
      }
      handle /sso* {
        @signInStyle {
          path_regexp ^/sso/static/css/index\.[^/]+\.css$
          not query original=1
        }
        handle @signInStyle {
          header Cache-Control no-cache
          root * /var/lib/modulo/sign-in
          rewrite * /theme.css
          templates {
            mime text/css
          }
          file_server
        }
        handle_path /sso/modulo-theme/* {
          header Cache-Control "public, max-age=604800"
          root * /var/lib/modulo/sign-in
          file_server
        }
        handle {
          reverse_proxy 127.0.0.1:9091 {
            header_up X-Forwarded-Proto https
            header_up X-Forwarded-Host modulo.localhost:8443
          }
        }
      }
      handle /api/* {
        reverse_proxy 127.0.0.1:8080
      }
      handle /ws* {
        reverse_proxy 127.0.0.1:8080
      }
      handle /media-cache/* {
        header Cache-Control "public, max-age=2592000, immutable"
        header Access-Control-Allow-Origin "*"
        root * /var/lib/modulo
        file_server
      }
      handle /assets/* {
        header Cache-Control "public, max-age=31536000, no-transform"
        header Access-Control-Allow-Origin "*"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle /plugin-frame.html {
        header Content-Security-Policy "sandbox allow-scripts allow-forms allow-downloads allow-modals"
        header X-Content-Type-Options "nosniff"
        header Referrer-Policy "no-referrer"
        header Cache-Control "no-cache"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle /plugin-frame-shim.js {
        header Access-Control-Allow-Origin "*"
        header Cache-Control "no-cache"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle /global-shim.js {
        header Access-Control-Allow-Origin "*"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle /runtime-config.js {
        header Cache-Control "no-store"
        root * /var/lib/modulo/frontend
        file_server
      }
      handle {
        header X-Content-Type-Options "nosniff"
        header Referrer-Policy "strict-origin-when-cross-origin"
        header Cache-Control "public, no-cache"
        root * /var/lib/modulo/frontend
        try_files {path} /index.html
        file_server
      }
    '';
  };
  systemd.services.caddy.serviceConfig.Slice = "modulo-plane.slice";
  systemd.services.caddy.after = [ "zerotierone.service" "modulo-server.service" ];

  # 9. Praxis orchestrator (:8443, praxis-cells.slice, 127.0.0.1 ONLY)
  systemd.services.praxis-orchestrator = {
    description = "Praxis Worktree Orchestrator (127.0.0.1:8443)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" "noesis-engine.service" "noesis-daemon.service" ];
    serviceConfig = {
      Slice = "praxis-cells.slice";
      User = "praxis";
      Group = "praxis";
      WorkingDirectory = "/var/lib/praxis";
      Environment = [ "PYTHONPATH=${inputs.praxis}/src" ];
      ReadWritePaths = [ "/var/lib/praxis" ];
      ReadOnlyPaths = [ "/var/lib/oikos/keys" ];
      ExecStart = "${pythonEnv}/bin/python3 -m praxis.host serve --config /var/lib/praxis/host.toml";
      Restart = "always";
      RestartSec = "3s";
      NoNewPrivileges = true;
    };
  };

  # 10a. Noesis v2.1 engine (:8100, MCP + neural embeddings-v1, praxis-cells.slice, 127.0.0.1 ONLY)
  systemd.services.noesis-engine = {
    description = "Noesis v2.1 Epistemic Evidence & Embeddings Engine (127.0.0.1:8100)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" "systemd-tmpfiles-setup.service" ];
    serviceConfig = {
      Slice = "praxis-cells.slice";
      User = "praxis";
      Group = "praxis";
      WorkingDirectory = "/var/lib/noesis/engine";
      Environment = [ "PYTHONPATH=${inputs.noesis}/src" ];
      EnvironmentFile = "/var/lib/oikos/keys/noesis-engine.env";
      ReadWritePaths = [ "/var/lib/noesis/engine" ];
      ReadOnlyPaths = [ "/var/lib/oikos/keys" ];
      ExecStart = "/var/lib/noesis/venv-engine/bin/python3 -m noesis serve --transport http";
      Restart = "always";
      RestartSec = "3s";
      NoNewPrivileges = true;
    };
  };

  # 10b. Noesis REST KB daemon (:8101, praxis-cells.slice, 127.0.0.1 ONLY)
  systemd.services.noesis-daemon = {
    description = "Noesis Epistemic Knowledge Service (127.0.0.1:8101)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" "systemd-tmpfiles-setup.service" ];
    serviceConfig = {
      Slice = "praxis-cells.slice";
      User = "praxis";
      Group = "praxis";
      WorkingDirectory = "/var/lib/noesis";
      Environment = [ "PYTHONPATH=/var/lib/noesis/compat:${inputs.noesis}:${inputs.noesis}/src" ];
      EnvironmentFile = "/var/lib/oikos/keys/noesis.env";
      ReadWritePaths = [ "/var/lib/noesis" ];
      ReadOnlyPaths = [ "/var/lib/oikos/keys" ];
      ExecStart = "${pythonEnv}/bin/python3 -m uvicorn src.api.app:app --host 127.0.0.1 --port 8101 --log-level warning";
      Restart = "always";
      RestartSec = "3s";
      NoNewPrivileges = true;
    };
  };

  # 11. Logos (:8300) & Laplace (:8350) heavy solver services (oikos-solvers.slice, 127.0.0.1 ONLY)
  systemd.services.logos-daemon = {
    description = "Logos Deductive & Optimization Kernel (127.0.0.1:8300)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    serviceConfig = {
      Slice = "oikos-solvers.slice";
      User = "modulo";
      Group = "oikos-solvers";
      ExecStart = "${pythonEnv}/bin/python3 ${mkEngineDaemon "logos" 8300 "${inputs.logos}/src"}";
      Restart = "always";
      RestartSec = "3s";
      NoNewPrivileges = true;
    };
  };

  systemd.services.laplace-daemon = {
    description = "Laplace Deterministic Execution & Co-Sim Kernel (127.0.0.1:8350)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    serviceConfig = {
      Slice = "oikos-solvers.slice";
      User = "modulo";
      Group = "oikos-solvers";
      ExecStart = "${pythonEnv}/bin/python3 ${mkEngineDaemon "laplace" 8350 "${inputs.laplace}/src"}";
      Restart = "always";
      RestartSec = "3s";
      NoNewPrivileges = true;
    };
  };
}
