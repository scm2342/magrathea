//go:build !magrathea_agent

package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// k8sSidecarBlock prints the parts of the pod template of a backend with the verifying sidecar (plan 66 §6), with the
// values of the publication pub of the cluster cluster. The first line is the title; the YAML has the indentation of
// the pod spec in a Deployment. doc/admin/kubernetes-caller-identity.md has the same lines (TestK8sSidecarBlock).
// The pin (the network fingerprint that the agent of this device checked; nil: a placeholder) and the field service
// are literal (S-520): only the chain comes from the ConfigMap, because the sidecar verifies the chain with the pin.
func k8sSidecarBlock(out io.Writer, version string, pub *raftv1.PublishService, cluster string, fingerprint []byte) {
	service := pub.GetService() + "." + pub.GetNamespace() + "." + cluster
	network := "<fingerprint>"
	if len(fingerprint) > 0 {
		network = hex.EncodeToString(fingerprint)
	}
	fmt.Fprintf(out, "Sidecar of the backend (the field service %s; the ConfigMap magrathea-identity in %s):\n", service,
		pub.GetNamespace())
	fmt.Fprintf(out, `      automountServiceAccountToken: false
      securityContext:
        fsGroup: 10001
      volumes:
        - name: magrathea-socket
          emptyDir: { medium: Memory, sizeLimit: 1Mi }
        - name: magrathea-identity
          configMap:
            name: magrathea-identity
            items: [{ key: chain, path: chain }]
      initContainers:
        - name: magrathea-serviceid
          # the digest: the content of magrathea-k8s-image-%s.digest of the release
          image: ghcr.io/scm2342/magrathea-k8s@sha256:<digest>
          restartPolicy: Always
          command: [/bin/magrathea-serviceid, sidecar]
          args:
            - -listen=:8443
            - -backend=unix:/run/magrathea/app/magrathea.sock
            - -backend-uid=10002
            - -network=%s
            - -service=%s
            - -chain=/etc/magrathea-identity/chain
            - -health=:8444
          ports:
            - { name: magrathea-id, containerPort: 8443 }
          readinessProbe: { httpGet: { path: /healthz, port: 8444 } }
          livenessProbe: { httpGet: { path: /healthz, port: 8444 } }
          securityContext:
            runAsUser: 10001
            runAsGroup: 10001
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: [ALL] }
            seccompProfile: { type: RuntimeDefault }
          resources:
            requests: { cpu: 10m, memory: 32Mi }
            limits: { cpu: 500m, memory: 64Mi }
          volumeMounts:
            - { name: magrathea-socket, mountPath: /run/magrathea }
            - { name: magrathea-identity, mountPath: /etc/magrathea-identity, readOnly: true }
`, version, network, service)
	var tcp []string
	for _, p := range pub.GetPorts() {
		if strings.EqualFold(p.GetProtocol(), "TCP") {
			tcp = append(tcp, fmt.Sprint(p.GetPort()))
		}
	}
	fmt.Fprintf(out, "  Set the targetPort of the TCP ports (%s) of the Service to 8443. The backend runs with the "+
		"uid 10002,\n  listens only on /run/magrathea/app/magrathea.sock (the folder with the mode 0750) and admits only "+
		"the uid 10001.\n", dashJoin(tcp))
	if len(fingerprint) == 0 {
		fmt.Fprintln(out, "  <fingerprint>: the network fingerprint of magrathea admin k8s cluster show on a Linux or macOS "+
			"device of the network\n  (this command has no agent socket).")
	}
}
