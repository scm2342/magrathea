# Monitoring content of plans/12 (step 0.6h2): the check of the alert rules and the dashboard, and
# `nix run .#monitoring-stack` (a local Prometheus and Grafana for `magrathea monitor serve`).
{ ... }:
{
  perSystem =
    { pkgs, lib, ... }:
    let
      alerts = ../contrib/monitoring/prometheus/alerts.yml;
      dashboards = ../contrib/monitoring/grafana;
      # The Prometheus configuration: the targets come from `magrathea monitor serve` (/sd), with its token.
      promConfig = tokenFile: sd: ''
        global:
          scrape_interval: 15s
          evaluation_interval: 15s
        rule_files:
          - ${alerts}
        scrape_configs:
          - job_name: magrathea
            honor_labels: true
            authorization:
              credentials_file: ${tokenFile}
            http_sd_configs:
              - url: ${sd}
                authorization:
                  credentials_file: ${tokenFile}
      '';
    in
    {
      checks.monitoring-rules =
        pkgs.runCommand "monitoring-rules"
          {
            nativeBuildInputs = [
              pkgs.prometheus.cli
              pkgs.jq
            ];
          }
          ''
            cp ${alerts} alerts.yml
            cp ${../contrib/monitoring/prometheus/alerts_test.yml} alerts_test.yml
            promtool check rules alerts.yml
            promtool test rules alerts_test.yml
            # Plan 41 §2.4: each alert has a runbook_url, and its anchor is a heading of doc/admin/runbooks.md.
            sed -n 's/^#\{1,6\} //p' ${../doc/admin/runbooks.md} | tr 'A-Z' 'a-z' | sed 's/[^a-z0-9 -]//g; s/ /-/g' > anchors
            [ "$(grep -c '^ *- alert:' alerts.yml)" = "$(grep -c 'runbook_url:' alerts.yml)" ] ||
              { echo "an alert without runbook_url"; exit 1; }
            for a in $(sed -n 's/.*runbook_url: "doc\/admin\/runbooks.md#\([^"]*\)".*/\1/p' alerts.yml); do
              grep -qx "$a" anchors || { echo "runbook_url: no section #$a in doc/admin/runbooks.md"; exit 1; }
            done
            echo token > token
            cat > prometheus.yml <<EOF
            ${promConfig "token" "http://127.0.0.1:9466/sd"}
            EOF
            promtool check config --syntax-only prometheus.yml
            for d in ${dashboards}/*.json; do jq -e '.uid and .title and (.panels | length > 0)' "$d" >/dev/null; done
            touch $out
          '';

      apps.monitoring-stack = {
        type = "app";
        meta.description = "A local Prometheus and Grafana with the Magrathea rules and dashboard (plans/12)";
        program = lib.getExe (
          pkgs.writeShellApplication {
            name = "monitoring-stack";
            runtimeInputs = [
              pkgs.prometheus
              pkgs.grafana
            ];
            text = ''
              state=''${XDG_STATE_HOME:-$HOME/.local/state}/magrathea-monitoring
              token=''${MAGRATHEA_MONITOR_TOKEN:-''${XDG_CONFIG_HOME:-$HOME/.config}/magrathea/monitor.token}
              sd=''${MAGRATHEA_MONITOR_SD:-http://127.0.0.1:9466/sd}
              if [ ! -r "$token" ]; then
                echo "no token $token: start 'magrathea monitor serve' first (it makes the token)" >&2
                exit 1
              fi
              mkdir -p "$state/prometheus" "$state/grafana/data" "$state/grafana/provisioning/datasources" \
                "$state/grafana/provisioning/dashboards"
              cat > "$state/prometheus.yml" <<EOF
              ${promConfig "$token" "$sd"}
              EOF
              cat > "$state/grafana/provisioning/datasources/prometheus.yml" <<EOF
              apiVersion: 1
              datasources:
                - name: Prometheus
                  uid: prometheus
                  type: prometheus
                  url: http://127.0.0.1:9090
              EOF
              cat > "$state/grafana/provisioning/dashboards/magrathea.yml" <<EOF
              apiVersion: 1
              providers:
                - name: magrathea
                  type: file
                  options:
                    path: ${dashboards}
              EOF
              cat > "$state/grafana/grafana.ini" <<EOF
              [server]
              http_addr = 127.0.0.1
              http_port = 3000
              [paths]
              data = $state/grafana/data
              provisioning = $state/grafana/provisioning
              [auth.anonymous]
              enabled = true
              org_role = Viewer
              [analytics]
              reporting_enabled = false
              check_for_updates = false
              EOF
              prometheus --config.file="$state/prometheus.yml" --storage.tsdb.path="$state/prometheus" \
                --web.listen-address=127.0.0.1:9090 &
              grafana server --homepath ${pkgs.grafana}/share/grafana --config "$state/grafana/grafana.ini" &
              echo "Prometheus: http://127.0.0.1:9090 (the alert rules), Grafana: http://127.0.0.1:3000 (dashboard Magrathea cluster). Ctrl-C to end."
              trap 'kill 0' INT TERM
              wait
            '';
          }
        );
      };
    };
}
