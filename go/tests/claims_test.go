package tests

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saichler/l8tunnel/go/tunnel/claims"
	"github.com/saichler/l8tunnel/go/tunnel/registry"
	"github.com/saichler/l8tunnel/go/types/tun"
)

// recordingSink keeps the engine's latest view and its commands.
type recordingSink struct {
	mu       sync.Mutex
	tunnels  map[string]*tun.TunLiveTunnel
	agents   map[string]*tun.TunAgent
	relays   map[string]*tun.TunRelay
	commands []*tun.TunCtlCommand
}

func newRecordingSink() *recordingSink {
	return &recordingSink{tunnels: map[string]*tun.TunLiveTunnel{}, agents: map[string]*tun.TunAgent{}, relays: map[string]*tun.TunRelay{}}
}

func (s *recordingSink) TunnelChanged(r *tun.TunLiveTunnel, change claims.Change) {
	deleted := change == claims.Deleted
	s.mu.Lock()
	defer s.mu.Unlock()
	if deleted {
		delete(s.tunnels, r.Name)
	} else {
		s.tunnels[r.Name] = r
	}
}

func (s *recordingSink) AgentChanged(r *tun.TunAgent, change claims.Change) {
	deleted := change == claims.Deleted
	s.mu.Lock()
	defer s.mu.Unlock()
	if deleted {
		delete(s.agents, r.AgentId)
	} else {
		s.agents[r.AgentId] = r
	}
}

func (s *recordingSink) RelayChanged(r *tun.TunRelay, change claims.Change) {
	deleted := change == claims.Deleted
	s.mu.Lock()
	defer s.mu.Unlock()
	if deleted {
		delete(s.relays, r.RelayId)
	} else {
		s.relays[r.RelayId] = r
	}
}

func (s *recordingSink) Command(c *tun.TunCtlCommand) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands = append(s.commands, c)
}

type staticDirectory struct {
	reservations []*tun.TunReservation
	sites        map[string]bool
}

func (d *staticDirectory) Reservations() []*tun.TunReservation { return d.reservations }
func (d *staticDirectory) IsSiteName(host string) bool         { return d.sites[host] }

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }

func newEngine(dir *staticDirectory) (*claims.Engine, *recordingSink, *fakeClock) {
	sink, clock := newRecordingSink(), &fakeClock{t: time.Unix(1_800_000_000, 0)}
	e := claims.New(claims.Config{
		Rules: registry.Rules{BaseDomain: baseDomain, ControlSNI: controlSNI, ReservedNames: []string{"www"}, PortMin: 22000, PortMax: 22009},
		Now:   clock.now,
	}, dir, sink)
	return e, sink, clock
}

func claimReq(relay, session, agent, token string, tunnels ...*tun.TunLiveTunnel) *tun.TunClaimRequest {
	return &tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_CLAIM, RelayId: relay, SessionId: session,
		AgentId: agent, TokenId: token, Tunnels: tunnels}
}

func sshTunnel(name string, port int32) *tun.TunLiveTunnel {
	return &tun.TunLiveTunnel{TunnelId: "id-" + name, Name: name, Type: tun.TunTunnelType_TUN_TUNNEL_TYPE_SSH, PublicPort: port}
}

func httpTunnel(name string, domains ...string) *tun.TunLiveTunnel {
	return &tun.TunLiveTunnel{TunnelId: "id-" + name, Name: name, Type: tun.TunTunnelType_TUN_TUNNEL_TYPE_HTTP, Domains: domains}
}

func expectClaimError(t *testing.T, resp *tun.TunClaimResponse, code tun.TunClaimError, what string) {
	t.Helper()
	if resp.Error != code {
		t.Errorf("%s: error %s (%q), want %s", what, resp.Error, resp.Message, code)
	}
}

func TestClaimsEngineClaimsAndPorts(t *testing.T) {
	dir := &staticDirectory{reservations: []*tun.TunReservation{{Name: "kept", TokenId: "tokB", PublicPort: 22000}},
		sites: map[string]bool{"admin." + baseDomain: true}}
	e, sink, _ := newEngine(dir)

	resp := e.Handle(claimReq("relay-0", "s1", "agentA", "tokA", sshTunnel("box", 0), httpTunnel("web", "app.custom.test")))
	if resp.Error != 0 || len(resp.Tunnels) != 2 {
		t.Fatalf("claim: %+v", resp)
	}
	// 22000 is reserved for "kept", so the lowest free port is 22001.
	if resp.Tunnels[0].PublicPort != 22001 || resp.Tunnels[0].State != tun.TunLiveState_TUN_LIVE_STATE_ACTIVE || resp.Tunnels[1].PublicPort != 0 {
		t.Fatalf("claimed records %+v", resp.Tunnels)
	}
	if sink.tunnels["box"].RelayId != "relay-0" {
		t.Fatal("the sink didn't see the claim")
	}

	expectClaimError(t, e.Handle(claimReq("relay-1", "s2", "agentB", "tokB", sshTunnel("box", 0))), tun.TunClaimError_TUN_CLAIM_ERROR_NAME_TAKEN, "another token's name")
	expectClaimError(t, e.Handle(claimReq("relay-1", "s2", "agentB", "tokB", sshTunnel("other", 22001))), tun.TunClaimError_TUN_CLAIM_ERROR_PORT_UNAVAILABLE, "a held port")
	expectClaimError(t, e.Handle(claimReq("relay-1", "s2", "agentB", "tokB", sshTunnel("other", 30000))), tun.TunClaimError_TUN_CLAIM_ERROR_PORT_NOT_ALLOWED, "a port outside the range")
	expectClaimError(t, e.Handle(claimReq("relay-1", "s2", "agentB", "tokA", sshTunnel("kept", 0))), tun.TunClaimError_TUN_CLAIM_ERROR_NAME_TAKEN, "another token's reservation")
	expectClaimError(t, e.Handle(claimReq("relay-1", "s2", "agentB", "tokB", httpTunnel("site2", "app.custom.test"))), tun.TunClaimError_TUN_CLAIM_ERROR_NAME_TAKEN, "a held domain")
	expectClaimError(t, e.Handle(claimReq("relay-1", "s2", "agentB", "tokB", httpTunnel("admin"))), tun.TunClaimError_TUN_CLAIM_ERROR_NAME_TAKEN, "an edge site's name")
	expectClaimError(t, e.Handle(claimReq("relay-1", "s2", "agentB", "tokB", httpTunnel("www"))), tun.TunClaimError_TUN_CLAIM_ERROR_INVALID, "a reserved name")
	expectClaimError(t, e.Handle(claimReq("relay-1", "s2", "agentB", "tokB", httpTunnel("Bad_Name"))), tun.TunClaimError_TUN_CLAIM_ERROR_INVALID, "an invalid name")

	// The reservation's owner gets its reserved port.
	resp = e.Handle(claimReq("relay-1", "s2", "agentB", "tokB", sshTunnel("kept", 0)))
	if resp.Error != 0 || resp.Tunnels[0].PublicPort != 22000 {
		t.Fatalf("reserved port: %+v", resp)
	}

	// All or nothing: one bad tunnel refuses the whole request.
	resp = e.Handle(claimReq("relay-1", "s3", "agentC", "tokC", sshTunnel("fine", 0), sshTunnel("box", 0)))
	expectClaimError(t, resp, tun.TunClaimError_TUN_CLAIM_ERROR_NAME_TAKEN, "one bad tunnel")
	if sink.tunnels["fine"] != nil {
		t.Fatal("a refused request claimed a tunnel")
	}

	// max tunnels counts the token's tunnels across relays.
	req := claimReq("relay-1", "s4", "agentD", "tokA", httpTunnel("third"))
	req.MaxTunnels = 2
	expectClaimError(t, e.Handle(req), tun.TunClaimError_TUN_CLAIM_ERROR_MAX_TUNNELS, "max tunnels")
}

func TestClaimsEngineTakeoverGraceAndLostRelay(t *testing.T) {
	e, sink, clock := newEngine(&staticDirectory{})
	e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_HEARTBEAT, RelayId: "relay-0"})
	e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_AGENT_UP, RelayId: "relay-0",
		Agent: &tun.TunAgent{AgentId: "agentA", SessionId: "s1", TokenId: "tokA", Version: "1.2"}})
	first := e.Handle(claimReq("relay-0", "s1", "agentA", "tokA", sshTunnel("box", 0)))
	port := first.Tunnels[0].PublicPort

	// The same agent reconnects through relay-1 before relay-0 noticed:
	// takeover, same port, and relay-0 is told to close the old tunnel.
	resp := e.Handle(claimReq("relay-1", "s2", "agentA", "tokA", sshTunnel("box", 0)))
	if resp.Error != 0 || resp.Tunnels[0].RelayId != "relay-1" || resp.Tunnels[0].PublicPort != port {
		t.Fatalf("takeover: %+v", resp)
	}
	if len(sink.commands) != 1 || sink.commands[0].Kind != tun.TunCtlCommandKind_TUN_CTL_COMMAND_KIND_TAKEN_OVER || sink.commands[0].RelayId != "relay-0" {
		t.Fatalf("takeover command %+v", sink.commands)
	}
	// A park from the old relay doesn't touch the new owner's tunnel.
	e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_PARK, RelayId: "relay-0", SessionId: "s1", Names: []string{"box"}})
	if sink.tunnels["box"].State != tun.TunLiveState_TUN_LIVE_STATE_ACTIVE {
		t.Fatal("a stale park parked the new owner's tunnel")
	}

	// relay-1 parks it; within the grace period only the token can claim it.
	e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_PARK, RelayId: "relay-1", SessionId: "s2", Names: []string{"box"}})
	if sink.tunnels["box"].State != tun.TunLiveState_TUN_LIVE_STATE_GRACE {
		t.Fatalf("park: %+v", sink.tunnels["box"])
	}
	expectClaimError(t, e.Handle(claimReq("relay-0", "s9", "agentZ", "tokZ", sshTunnel("box", 0))), tun.TunClaimError_TUN_CLAIM_ERROR_NAME_TAKEN, "a parked name")
	resp = e.Handle(claimReq("relay-0", "s3", "agentA2", "tokA", sshTunnel("box", 0)))
	if resp.Error != 0 || resp.Tunnels[0].PublicPort != port {
		t.Fatalf("reclaim by the token: %+v", resp)
	}

	// relay-0 goes silent: it is lost, its tunnels parked, its agents in grace.
	e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_AGENT_UP, RelayId: "relay-0",
		Agent: &tun.TunAgent{AgentId: "agentA2", SessionId: "s3", TokenId: "tokA"}})
	clock.add(claims.DefaultRelayTimeout + time.Second)
	e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_HEARTBEAT, RelayId: "relay-1"})
	e.Sweep()
	if sink.relays["relay-0"].State != tun.TunRelayState_TUN_RELAY_STATE_DOWN || sink.relays["relay-1"].State != tun.TunRelayState_TUN_RELAY_STATE_READY {
		t.Fatalf("relay states %v / %v", sink.relays["relay-0"].State, sink.relays["relay-1"].State)
	}
	if sink.tunnels["box"].State != tun.TunLiveState_TUN_LIVE_STATE_GRACE ||
		sink.agents["agentA2"].State != tun.TunAgentState_TUN_AGENT_STATE_GRACE ||
		sink.agents["agentA2"].DisconnectReason != tun.TunDisconnectReason_TUN_DISCONNECT_REASON_RELAY_LOST {
		t.Fatalf("after relay loss: %+v %+v", sink.tunnels["box"], sink.agents["agentA2"])
	}
	// After the grace period the name is free and the agent offline; after
	// the retention the agent record goes.
	clock.add(claims.DefaultGrace + time.Second)
	e.Sweep()
	if sink.tunnels["box"] != nil || sink.agents["agentA2"].State != tun.TunAgentState_TUN_AGENT_STATE_OFFLINE {
		t.Fatalf("after the grace period: %+v %+v", sink.tunnels["box"], sink.agents["agentA2"])
	}
	clock.add(claims.DefaultOfflineRetention + time.Second)
	e.Sweep()
	if sink.agents["agentA2"] != nil || sink.relays["relay-0"] != nil {
		t.Fatal("offline agent or lost relay kept past retention")
	}
}

func TestClaimsEngineAnnounceAndCommands(t *testing.T) {
	e, sink, _ := newEngine(&staticDirectory{})
	e.Handle(claimReq("relay-0", "s1", "agentA", "tokA", httpTunnel("web")))
	// A restarted relay-1 announces a tunnel relay-0 now holds for another
	// agent: that is a conflict relay-1 must close.
	resp := e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_ANNOUNCE, RelayId: "relay-1",
		Relay:   &tun.TunRelay{PodIp: "10.0.0.2"},
		Tunnels: []*tun.TunLiveTunnel{{Name: "web", AgentId: "agentB", TokenId: "tokA"}, {Name: "api", AgentId: "agentB", TokenId: "tokA"}}})
	if len(resp.Conflicts) != 1 || resp.Conflicts[0] != "web" || sink.tunnels["api"].RelayId != "relay-1" {
		t.Fatalf("announce: %+v", resp)
	}

	if err := e.Command(&tun.TunCtlCommand{Kind: tun.TunCtlCommandKind_TUN_CTL_COMMAND_KIND_DRAIN, RelayId: "relay-1"}); err != nil {
		t.Fatal(err)
	}
	if sink.relays["relay-1"].State != tun.TunRelayState_TUN_RELAY_STATE_DRAINING {
		t.Fatal("drain didn't mark the relay")
	}
	cmd := &tun.TunCtlCommand{Kind: tun.TunCtlCommandKind_TUN_CTL_COMMAND_KIND_DISCONNECT_TUNNEL, TunnelId: "id-web"}
	if err := e.Command(cmd); err != nil || cmd.RelayId != "relay-0" {
		t.Fatalf("disconnect tunnel routed to %q: %v", cmd.RelayId, err)
	}
	if err := e.Command(&tun.TunCtlCommand{Kind: tun.TunCtlCommandKind_TUN_CTL_COMMAND_KIND_DISCONNECT_AGENT, AgentId: "nobody"}); !errors.Is(err, claims.ErrNotFound) {
		t.Fatalf("disconnecting an unknown agent: %v", err)
	}
	// Simulated records are refused unless the engine allows them.
	resp = e.Handle(claimReq("demo-relay", "s", "a", "t", &tun.TunLiveTunnel{Name: "demo-x", Type: tun.TunTunnelType_TUN_TUNNEL_TYPE_HTTP, Simulated: true}))
	if resp.Error != tun.TunClaimError_TUN_CLAIM_ERROR_FORBIDDEN || !strings.Contains(resp.Message, "simulated") {
		t.Fatalf("simulated claim: %+v", resp)
	}
}

// After a registry restart nothing holds a tunnel's port; the port its
// agent had before is given back when it's still free.
func TestClaimGivesBackThePreviousPort(t *testing.T) {
	e, _, _ := newEngine(&staticDirectory{})
	withPrevious := func(name string, prev int32) *tun.TunLiveTunnel {
		tl := sshTunnel(name, 0)
		tl.PreviousPort = prev
		return tl
	}
	resp := e.Handle(claimReq("r1", "s1", "a1", "tok", withPrevious("box", 22005)))
	if resp.Error != 0 || resp.Tunnels[0].PublicPort != 22005 {
		t.Fatalf("a free previous port: %+v", resp)
	}
	// Taken by another tunnel: the lowest free port, as without one.
	resp = e.Handle(claimReq("r1", "s2", "a2", "tok2", withPrevious("other", 22005)))
	if resp.Error != 0 || resp.Tunnels[0].PublicPort != 22000 {
		t.Fatalf("a previous port another tunnel holds: %+v", resp)
	}
	// Outside the range: ignored.
	resp = e.Handle(claimReq("r1", "s3", "a3", "tok3", withPrevious("far", 30000)))
	if resp.Error != 0 || resp.Tunnels[0].PublicPort != 22001 {
		t.Fatalf("a previous port outside the range: %+v", resp)
	}
}

// A reservation is the explicit setting: when an admin moves it, the tunnel
// takes the reserved port at its next claim, even while it still holds
// (or is parked on) its old one.
func TestClaimReservationWinsOverTheHeldPort(t *testing.T) {
	dir := &staticDirectory{}
	e, _, _ := newEngine(dir)
	resp := e.Handle(claimReq("r1", "s1", "a1", "tok", sshTunnel("box", 0)))
	if resp.Error != 0 || resp.Tunnels[0].PublicPort != 22000 {
		t.Fatalf("first claim: %+v", resp)
	}
	dir.reservations = []*tun.TunReservation{{Name: "box", TokenId: "tok", PublicPort: 22007}}
	resp = e.Handle(claimReq("r1", "s2", "a1", "tok", sshTunnel("box", 0)))
	if resp.Error != 0 || resp.Tunnels[0].PublicPort != 22007 {
		t.Fatalf("after moving the reservation to 22007: %+v", resp)
	}
}

func TestClaimsEnginePurgeToken(t *testing.T) {
	e, sink, _ := newEngine(&staticDirectory{})
	for _, a := range []struct{ agent, session, token, name string }{{"agentA", "s1", "tokA", "boxa"}, {"agentB", "s2", "tokB", "boxb"}} {
		e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_AGENT_UP, RelayId: "relay-0",
			Agent: &tun.TunAgent{AgentId: a.agent, SessionId: a.session, TokenId: a.token}})
		if resp := e.Handle(claimReq("relay-0", a.session, a.agent, a.token, sshTunnel(a.name, 0), httpTunnel(a.name+"-web", a.name+".custom.test"))); resp.Error != 0 {
			t.Fatalf("claim %s: %+v", a.name, resp)
		}
	}
	port := sink.tunnels["boxa"].PublicPort
	// tokA's agent disconnects: its names are held and the agent is in grace.
	e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_PARK, RelayId: "relay-0", SessionId: "s1", Names: []string{"boxa", "boxa-web"}})
	e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_AGENT_DOWN, RelayId: "relay-0", SessionId: "s1", AgentId: "agentA"})
	if sink.tunnels["boxa"].State != tun.TunLiveState_TUN_LIVE_STATE_GRACE || sink.agents["agentA"].State != tun.TunAgentState_TUN_AGENT_STATE_GRACE {
		t.Fatal("tokA's records aren't in grace")
	}

	expectClaimError(t, e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_PURGE_TOKEN}), tun.TunClaimError_TUN_CLAIM_ERROR_INVALID, "a purge without a token")
	// The revocation purges tokA at once; it needs no relay.
	if resp := e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_PURGE_TOKEN, TokenId: "tokA"}); resp.Error != 0 {
		t.Fatalf("purge: %+v", resp)
	}
	if sink.tunnels["boxa"] != nil || sink.tunnels["boxa-web"] != nil || sink.agents["agentA"] != nil {
		t.Fatalf("tokA's records kept: %+v %+v %+v", sink.tunnels["boxa"], sink.tunnels["boxa-web"], sink.agents["agentA"])
	}
	if sink.tunnels["boxb"] == nil || sink.tunnels["boxb-web"] == nil || sink.agents["agentB"] == nil {
		t.Fatal("the purge removed another token's records")
	}
	// Its names, port and domain are free for anyone now.
	resp := e.Handle(claimReq("relay-0", "s3", "agentC", "tokC", sshTunnel("boxa", port), httpTunnel("boxa-web", "boxa.custom.test")))
	if resp.Error != 0 || resp.Tunnels[0].PublicPort != port {
		t.Fatalf("claim after the purge: %+v", resp)
	}
}

// A restarted registry starts empty and its REANNOUNCE can be lost; the
// relays' heartbeats carry their full state and rebuild the tables anyway.
func TestClaimsEngineHeartbeatRebuildsAfterRestart(t *testing.T) {
	e, sink, clock := newEngine(&staticDirectory{})
	box := sshTunnel("box", 22003)
	box.AgentId, box.TokenId, box.SessionId, box.State = "agentA", "tokA", "s1", tun.TunLiveState_TUN_LIVE_STATE_ACTIVE
	agentA := &tun.TunAgent{AgentId: "agentA", SessionId: "s1", TokenId: "tokA", State: tun.TunAgentState_TUN_AGENT_STATE_ONLINE}
	beat := func(relay string, tunnels []*tun.TunLiveTunnel, agents []*tun.TunAgent) *tun.TunClaimResponse {
		return e.Handle(&tun.TunClaimRequest{Kind: tun.TunClaimKind_TUN_CLAIM_KIND_HEARTBEAT, RelayId: relay,
			Relay: &tun.TunRelay{RelayId: relay}, Tunnels: tunnels, Agents: agents})
	}

	beat("relay-0", []*tun.TunLiveTunnel{box}, []*tun.TunAgent{agentA})
	if sink.tunnels["box"] == nil || sink.tunnels["box"].RelayId != "relay-0" || sink.tunnels["box"].PublicPort != 22003 ||
		sink.agents["agentA"] == nil || sink.relays["relay-0"] == nil {
		t.Fatalf("the first heartbeat didn't rebuild the tables: %+v %+v", sink.tunnels["box"], sink.agents["agentA"])
	}
	// The port is indexed: another token can't take it.
	expectClaimError(t, e.Handle(claimReq("relay-0", "s9", "agentZ", "tokZ", sshTunnel("other", 22003))), tun.TunClaimError_TUN_CLAIM_ERROR_PORT_UNAVAILABLE, "the rebuilt tunnel's port")

	// relay-1 reports the same name for a different agent: relay-0 holds it,
	// so relay-1 is told to close its copy.
	dup := sshTunnel("box", 22004)
	dup.AgentId, dup.TokenId, dup.SessionId, dup.TunnelId = "agentB", "tokA", "s2", "id-dup"
	resp := beat("relay-1", []*tun.TunLiveTunnel{dup}, nil)
	if len(resp.Conflicts) != 1 || sink.tunnels["box"].RelayId != "relay-0" {
		t.Fatalf("conflict: %+v, owner %s", resp, sink.tunnels["box"].RelayId)
	}
	if n := len(sink.commands); n != 1 || sink.commands[0].Kind != tun.TunCtlCommandKind_TUN_CTL_COMMAND_KIND_TAKEN_OVER ||
		sink.commands[0].RelayId != "relay-1" || sink.commands[0].TunnelId != "id-dup" {
		t.Fatalf("conflict commands %+v", sink.commands)
	}

	// relay-0 goes silent and is marked lost; its tunnel is parked. When its
	// heartbeats return, the tunnel is active again.
	clock.add(claims.DefaultRelayTimeout + time.Second)
	beat("relay-1", nil, nil)
	e.Sweep()
	if sink.relays["relay-0"].State != tun.TunRelayState_TUN_RELAY_STATE_DOWN || sink.tunnels["box"].State != tun.TunLiveState_TUN_LIVE_STATE_GRACE {
		t.Fatalf("relay loss: %v %v", sink.relays["relay-0"].State, sink.tunnels["box"].State)
	}
	beat("relay-0", []*tun.TunLiveTunnel{box}, []*tun.TunAgent{agentA})
	if sink.relays["relay-0"].State != tun.TunRelayState_TUN_RELAY_STATE_READY || sink.tunnels["box"].State != tun.TunLiveState_TUN_LIVE_STATE_ACTIVE ||
		sink.agents["agentA"].State != tun.TunAgentState_TUN_AGENT_STATE_ONLINE {
		t.Fatalf("relay back: %v %+v %+v", sink.relays["relay-0"].State, sink.tunnels["box"], sink.agents["agentA"])
	}
	// Later heartbeats are plain heartbeats: counters only, no commands.
	box2 := sshTunnel("box", 22003)
	box2.AgentId, box2.TokenId, box2.SessionId, box2.State, box2.TotalConns = "agentA", "tokA", "s1", tun.TunLiveState_TUN_LIVE_STATE_ACTIVE, 7
	beat("relay-0", []*tun.TunLiveTunnel{box2}, []*tun.TunAgent{agentA})
	if sink.tunnels["box"].TotalConns != 7 || len(sink.commands) != 1 {
		t.Fatalf("plain heartbeat: %+v, %d commands", sink.tunnels["box"], len(sink.commands))
	}
}
