package webproxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jumpserver-dev/sdk-go/model"
	"github.com/jumpserver/koko/pkg/logger"
	"github.com/jumpserver/koko/pkg/srvconn"
	gossh "golang.org/x/crypto/ssh"
)

const pendingRouteTTL = time.Minute

var errOutsideAsset = errors.New("destination is not the asset host, refused on gateway route")

// gatewayRoute carries one Web session through the SSH gateway of its zone.
// Each session has its own transport, so connections are never shared between
// zones that reuse the same private addresses.
type gatewayRoute struct {
	gateway   model.Gateway
	host      string
	transport *http.Transport

	mu     sync.Mutex
	client *srvconn.SSHClient
	closed bool
}

type pendingRoute struct {
	route   *gatewayRoute // nil means a direct connection
	expires time.Time
}

type routeStore struct {
	mu    sync.Mutex
	base  *http.Transport
	items map[string]pendingRoute
}

func newRouteStore(base *http.Transport) *routeStore {
	return &routeStore{base: base, items: make(map[string]pendingRoute)}
}

func (s *routeStore) put(tokenID string, token webConnectToken) {
	var route *gatewayRoute
	if token.Gateway != nil {
		route = &gatewayRoute{gateway: *token.Gateway}
		if target, _, err := credentialTarget(token.ConnectToken); err == nil {
			if parsed, err := url.Parse(target); err == nil {
				route.host = parsed.Hostname()
			}
		}
		route.transport = s.base.Clone()
		route.transport.DialContext = route.dial
		logger.Infof("Web proxy uses gateway %s for %s", route.gateway.Address, route.host)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, item := range s.items {
		if now.After(item.expires) {
			delete(s.items, id)
		}
	}
	s.items[tokenID] = pendingRoute{route: route, expires: now.Add(pendingRouteTTL)}
}

func (s *routeStore) take(tokenID string) (*gatewayRoute, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[tokenID]
	delete(s.items, tokenID)
	return item.route, ok
}

// gatewayRecorder remembers the gateway of every consumed connection token.
type gatewayRecorder struct {
	webProxyService
	routes *routeStore
}

func (g gatewayRecorder) GetConnectTokenInfo(tokenID string, expireNow bool) (webConnectToken, error) {
	token, err := g.webProxyService.GetConnectTokenInfo(tokenID, expireNow)
	if err == nil && expireNow {
		g.routes.put(tokenID, token)
	}
	return token, err
}

func (r *gatewayRoute) sshClient() (*srvconn.SSHClient, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errors.New("Web proxy session is closed")
	}
	if r.client != nil {
		return r.client, nil
	}
	account := r.gateway.Account
	options := []srvconn.SSHClientOption{
		srvconn.SSHClientHost(r.gateway.Address),
		srvconn.SSHClientPort(r.gateway.Protocols.GetProtocolPort(model.ProtocolSSH)),
		srvconn.SSHClientUsername(account.Username),
		srvconn.SSHClientTimeout(10),
	}
	if account.IsSSHKey() {
		options = append(options, srvconn.SSHClientPrivateKey(account.Secret))
	} else {
		options = append(options, srvconn.SSHClientPassword(account.Secret))
	}
	client, err := srvconn.NewSSHClient(options...)
	if err != nil {
		return nil, err
	}
	r.client = client
	return client, nil
}

func (r *gatewayRoute) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil || r.host == "" || !strings.EqualFold(host, r.host) {
		return nil, errOutsideAsset
	}
	client, err := r.sshClient()
	if err != nil {
		return nil, err
	}
	conn, err := client.DialContext(ctx, network, address)
	if err != nil {
		var refused *gossh.OpenChannelError
		if !errors.As(err, &refused) && ctx.Err() == nil {
			r.drop(client)
		}
		return nil, err
	}
	return conn, nil
}

// drop discards a broken gateway connection so the next request reconnects.
func (r *gatewayRoute) drop(client *srvconn.SSHClient) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.client == client {
		_ = client.Close()
		r.client = nil
	}
}

func (r *gatewayRoute) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.transport.CloseIdleConnections()
	if r.client != nil {
		_ = r.client.Close()
		r.client = nil
	}
}
