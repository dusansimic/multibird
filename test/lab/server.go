package lab

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

const startTimeout = 60 * time.Second

// serverReady is the log line after which a management server is usable.
const serverReady = "Signal server registered"

// startNetwork starts the management server of a network. If the network has a
// routing peer, it also starts it and routes its LAN into the network.
func (l *Lab) startNetwork(ctx context.Context, n Network) (networkState, error) {
	var ns networkState
	if err := l.startServer(ctx, n); err != nil {
		return ns, err
	}
	ns, err := l.setupAccount(ctx, n)
	if err != nil {
		return ns, err
	}
	if err := l.setRange(ctx, n, ns, n.Overlay); err != nil {
		return ns, err
	}
	if !n.routed() {
		return ns, nil
	}
	if ns.SetupKey, err = l.createSetupKey(ctx, n, ns.Token); err != nil {
		return ns, err
	}
	if err := l.startRouter(ctx, n, ns); err != nil {
		return ns, err
	}
	if _, err := l.createRoute(ctx, n, ns.Token, "lan-"+n.Name, n.LAN, ""); err != nil {
		return ns, err
	}
	return ns, nil
}

func (l *Lab) startServer(ctx context.Context, n Network) error {
	config, err := serverConfig(l.ManagementURL(n))
	if err != nil {
		return err
	}
	path, err := l.writePrivate("mgmt-"+n.Name+".yaml", []byte(config))
	if err != nil {
		return err
	}
	// The database is on tmpfs: a new server container is a new network.
	if _, err := podman(ctx, nil, "run", "--detach", "--name", l.serverName(n), "--network", l.networkName(),
		"--env", "NB_SETUP_PAT_ENABLED=true", "--env", "NB_DISABLE_GEOLOCATION=true",
		"--tmpfs", "/var/lib/netbird",
		"--volume", path+":/etc/netbird/config.yaml:ro,Z", serverImage); err != nil {
		return fmt.Errorf("start management server: %w", err)
	}
	err = WaitFor(ctx, startTimeout, serverReady, func(ctx context.Context) (bool, error) {
		ok, err := running(ctx, l.serverName(n))
		if err != nil {
			return false, err
		}
		if !ok {
			return false, errors.New("the server stopped")
		}
		out, err := containerLog(ctx, l.serverName(n))
		if err != nil {
			return false, err
		}
		return strings.Contains(out, serverReady), nil
	})
	if err != nil {
		return fmt.Errorf("%w\n%s", err, l.logs(ctx, l.serverName(n)))
	}
	return nil
}

// logs returns the end of the log of a container, for error messages.
func (l *Lab) logs(ctx context.Context, name string) string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	out, err := containerLog(ctx, "--tail", "30", name)
	if err != nil {
		return err.Error()
	}
	return out
}

func serverConfig(url string) (string, error) {
	secrets := make([]byte, 64)
	if _, err := rand.Read(secrets); err != nil {
		return "", fmt.Errorf("make server secrets: %w", err)
	}
	return fmt.Sprintf(`server:
  listenAddress: ":80"
  exposedAddress: %[1]q
  stunPorts: [3478]
  metricsPort: 9090
  healthcheckAddress: ":9000"
  logLevel: "info"
  logFile: "console"
  authSecret: %[2]q
  dataDir: "/var/lib/netbird/"
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  auth:
    issuer: "%[3]s/oauth2"
    cliRedirectURIs: ["http://localhost:53000/"]
  store:
    engine: "sqlite"
    encryptionKey: %[4]q
`, url, base64.RawURLEncoding.EncodeToString(secrets[:32]), strings.TrimSuffix(url, ":80"),
		base64.StdEncoding.EncodeToString(secrets[32:])), nil
}

// setupAccount creates the owner of a new server and returns its access token.
func (l *Lab) setupAccount(ctx context.Context, n Network) (networkState, error) {
	password := rand.Text() + "-a1!"
	request := map[string]any{
		"email": "admin@lab-" + n.Name + ".test", "password": password, "name": "lab",
		"create_pat": true, "pat_expire_in": 30,
	}
	var owner struct {
		Token string `json:"personal_access_token"`
	}
	if err := l.call(ctx, n, "", "POST", "/setup", request, &owner); err != nil {
		return networkState{}, fmt.Errorf("set up the server: %w", err)
	}
	if owner.Token == "" {
		return networkState{}, errors.New("set up the server: no access token in the response")
	}

	acc, err := l.account(ctx, n, owner.Token)
	if err != nil {
		return networkState{}, err
	}
	id, ok := acc["id"].(string)
	if !ok {
		return networkState{}, errors.New("account has no id")
	}
	return networkState{Token: owner.Token, AccountID: id}, nil
}
