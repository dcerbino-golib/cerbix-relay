//go:build linux

package transport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

// ErrNonlocalBind reports that the origin oracle cannot be trusted because the
// network namespace allows binding to nonlocal addresses.
var ErrNonlocalBind = errors.New("transport: net.ipv4.ip_nonlocal_bind is not 0; origin cannot be verified")

const nonlocalBindPath = "/proc/sys/net/ipv4/ip_nonlocal_bind"

// ipMulticastAll is IP_MULTICAST_ALL from the Linux UAPI (49); the syscall
// package does not define it on every GOARCH.
const ipMulticastAll = 49

// Open validates cfg, derives its topology and opens every socket, or none.
// It never changes host configuration and never falls back to other
// interfaces, addresses or ports.
func Open(cfg config.Config) (*Transport, error) {
	specs, caps, err := Topology(cfg)
	if err != nil {
		return nil, err
	}
	if err := checkNonlocalBind(nonlocalBindPath); err != nil {
		return nil, err
	}
	socks, err := openAll(specs, openLinux)
	if err != nil {
		return nil, err
	}
	return newTransport(caps, socks), nil
}

func checkNonlocalBind(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("transport: cannot read nonlocal bind setting: %w", err)
	}
	if strings.TrimSpace(string(b)) != "0" {
		return ErrNonlocalBind
	}
	return nil
}

// CheckTopology re-validates, against the live kernel state, every condition
// that Open required of the host: ip_nonlocal_bind=0 and, for each socket,
// an interface with the configured name, the same index as at Open (not a
// replacement), administratively up, with the required flags and the exact
// configured address/prefix. It reads only (rtnetlink and /proc) and changes
// nothing; it never rebinds or selects another interface. A nil result is a
// snapshot: the state can change immediately afterwards, and there is no
// atomicity with a later sendmsg. It is safe to call concurrently with
// Receive and Send.
func (t *Transport) CheckTopology() error {
	if t == nil || t.closed {
		return ErrClosed
	}
	if err := checkNonlocalBind(nonlocalBindPath); err != nil {
		return err
	}
	checked := map[string]bool{}
	for _, k := range t.sockets {
		key := k.spec.Interface.Name + "/" + k.spec.Role.String()
		if checked[key] {
			continue
		}
		checked[key] = true
		index, err := resolveInterface(k.spec)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrTopologyChanged, err)
		}
		if index != k.ifindex {
			return fmt.Errorf("%w: %s: interface %s replaced", ErrTopologyChanged, k.spec.Role, k.spec.Interface.Name)
		}
	}
	return nil
}

func stepErr(r SocketRole, step string, err error) error {
	return fmt.Errorf("transport: %s: %s: %w", r, step, err)
}

// resolveInterface returns the index of the configured interface after
// verifying it is administratively up and carries the configured
// address/prefix and required flags. Carrier (IFF_RUNNING) is not required.
func resolveInterface(s SocketSpec) (int, error) {
	ifi, err := net.InterfaceByName(s.Interface.Name)
	if err != nil {
		return 0, stepErr(s.Role, "interface", err)
	}
	if ifi.Flags&net.FlagUp == 0 {
		return 0, stepErr(s.Role, "interface down", syscall.ENETDOWN)
	}
	if s.Group.IsValid() && ifi.Flags&net.FlagMulticast == 0 || (s.Role == ClientWake || s.Broadcast) && ifi.Flags&net.FlagBroadcast == 0 {
		return 0, stepErr(s.Role, "interface flags", syscall.EINVAL)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return 0, stepErr(s.Role, "interface addresses", err)
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP.To4())
		ones, bits := n.Mask.Size()
		if ok && bits == 32 && ip == s.Interface.Address && ones == s.Interface.Prefix.Bits() {
			return ifi.Index, nil
		}
	}
	return 0, stepErr(s.Role, "interface address", syscall.EADDRNOTAVAIL)
}

func openLinux(s SocketSpec) (*Socket, error) {
	index, err := resolveInterface(s)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.IPPROTO_UDP)
	if err != nil {
		return nil, stepErr(s.Role, "socket", err)
	}
	owned := true
	defer func() {
		if owned {
			syscall.Close(fd)
		}
	}()
	if err := configure(fd, s, index); err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "cerbix-"+s.Role.String())
	owned = false // f owns fd now
	pc, err := net.FilePacketConn(f)
	f.Close() // FilePacketConn duplicated the descriptor
	if err != nil {
		return nil, stepErr(s.Role, "file conn", err)
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, stepErr(s.Role, "file conn", syscall.EPROTOTYPE)
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		uc.Close()
		return nil, stepErr(s.Role, "raw conn", err)
	}
	k := &Socket{spec: s, ifindex: index, conn: &linuxConn{uc, rc}, origin: probeOrigin}
	if s.Ingress != 0 {
		k.buf, k.oob = make([]byte, s.RecvLimit), make([]byte, oobSpace)
	}
	return k, nil
}

// configure applies the documented options, binds and joins. Every option is
// unprivileged except binding a port below 1024 (see README).
func configure(fd int, s SocketSpec, index int) error {
	set := func(level, opt, v int, name string) error {
		if err := syscall.SetsockoptInt(fd, level, opt, v); err != nil {
			return stepErr(s.Role, name, err)
		}
		return nil
	}
	if s.ReuseAddr {
		if err := set(syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1, "SO_REUSEADDR"); err != nil {
			return err
		}
	}
	if s.Ingress != 0 {
		if err := set(syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1, "IP_PKTINFO"); err != nil {
			return err
		}
		// Kernel receive-queue drop count as ancillary data (F3); unprivileged.
		if err := set(syscall.SOL_SOCKET, syscall.SO_RXQ_OVFL, 1, "SO_RXQ_OVFL"); err != nil {
			return err
		}
	} else if err := set(syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1, "SO_RCVBUF"); err != nil {
		return err // egress-only: bound the never-read queue to the kernel minimum
	}
	if err := set(syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0, "IP_MULTICAST_LOOP"); err != nil {
		return err
	}
	ifaddr := s.Interface.Address.As4()
	if s.Group.IsValid() {
		if err := set(syscall.IPPROTO_IP, ipMulticastAll, 0, "IP_MULTICAST_ALL"); err != nil {
			return err
		}
	}
	if s.MulticastEgr {
		if err := syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, &syscall.IPMreqn{Address: ifaddr, Ifindex: int32(index)}); err != nil {
			return stepErr(s.Role, "IP_MULTICAST_IF", err)
		}
		if err := set(syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, s.MulticastTTL, "IP_MULTICAST_TTL"); err != nil {
			return err
		}
	}
	if s.Broadcast {
		if err := set(syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1, "SO_BROADCAST"); err != nil {
			return err
		}
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: int(s.Bind.Port()), Addr: s.Bind.Addr().As4()}); err != nil {
		return stepErr(s.Role, "bind", err)
	}
	if s.Group.IsValid() {
		m := &syscall.IPMreqn{Multiaddr: s.Group.As4(), Address: ifaddr, Ifindex: int32(index)}
		if err := syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, m); err != nil {
			return stepErr(s.Role, "IP_ADD_MEMBERSHIP", err)
		}
	}
	return nil
}

// probeOrigin asks the kernel whether a is an address of this network
// namespace by binding a transient socket to a:0. EADDRNOTAVAIL means
// NonLocal; any other failure is Unknown (fail closed). Loopback is Local.
// This is not source authentication: IPv4 sources can be spoofed on-link.
func probeOrigin(a netip.Addr) policy.Origin {
	if !a.Is4() {
		return policy.UnknownOrigin
	}
	if a.IsLoopback() {
		return policy.Local
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_UDP)
	if err != nil {
		return policy.UnknownOrigin
	}
	defer syscall.Close(fd)
	switch err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: a.As4()}); err {
	case nil:
		return policy.Local
	case syscall.EADDRNOTAVAIL:
		return policy.NonLocal
	}
	return policy.UnknownOrigin
}

type linuxConn struct {
	uc *net.UDPConn
	rc syscall.RawConn
}

func (c *linuxConn) recv(buf, oob []byte) (ingressFacts, error) {
	var f ingressFacts
	var rerr error
	err := c.rc.Read(func(fd uintptr) bool {
		for {
			n, oobn, flags, from, e := syscall.Recvmsg(int(fd), buf, oob, syscall.MSG_TRUNC)
			if e == syscall.EINTR {
				continue
			}
			if e == syscall.EAGAIN {
				return false
			}
			if e != nil {
				rerr = e
				return true
			}
			f = ingressFacts{n: n, truncated: flags&syscall.MSG_TRUNC != 0, ctrunc: flags&syscall.MSG_CTRUNC != 0, oob: oob[:oobn]}
			if sa, ok := from.(*syscall.SockaddrInet4); ok {
				f.from = netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(sa.Port))
			}
			return true
		}
	})
	if errors.Is(err, net.ErrClosed) {
		return ingressFacts{}, ErrClosed
	}
	if err != nil {
		return ingressFacts{}, err
	}
	return f, rerr
}

// send performs at most one nonblocking sendmsg. It never waits for
// writability: EAGAIN is reported as an attempted failure.
func (c *linuxConn) send(p, oob []byte, to netip.AddrPort, before func() bool) (bool, int, error) {
	sa := &syscall.SockaddrInet4{Port: int(to.Port()), Addr: to.Addr().As4()}
	attempted := false
	var n int
	var serr error
	err := c.rc.Write(func(fd uintptr) bool {
		if !before() {
			return true
		}
		attempted = true
		n, serr = syscall.SendmsgN(int(fd), p, oob, sa, syscall.MSG_DONTWAIT)
		return true
	})
	if !attempted {
		return false, 0, err
	}
	return true, n, serr
}

func (c *linuxConn) setReadDeadline(t time.Time) error { return c.uc.SetReadDeadline(t) }
func (c *linuxConn) close() error                      { return c.uc.Close() }
