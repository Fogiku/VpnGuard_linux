package main

import (
	"encoding/binary"
	"net/netip"
	"syscall"

	lf "vpnguard/adapters/linuxflow"
)

const (
	newGroup     = 1
	destroyGroup = 4
)

func subscribe() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	if err = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TIMESTAMPNS, 1); err == nil {
		err = syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: newGroup | destroyGroup})
	}
	if err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

type receive func([]byte, []byte) (int, int, int, syscall.Sockaddr, error)

func receiver(fd int) receive {
	return func(raw, oob []byte) (int, int, int, syscall.Sockaddr, error) {
		return syscall.Recvmsg(fd, raw, oob, syscall.MSG_DONTWAIT)
	}
}

func timestamp(data []byte) int64 {
	msgs, err := syscall.ParseSocketControlMessage(data)
	if err != nil || len(msgs) != 1 {
		return 0
	}
	m := msgs[0]
	if m.Header.Level != syscall.SOL_SOCKET || m.Header.Type != syscall.SCM_TIMESTAMPNS || len(m.Data) != 16 {
		return 0
	}
	sec, nsec := binary.NativeEndian.Uint64(m.Data), binary.NativeEndian.Uint64(m.Data[8:])
	if sec == 0 || sec > 1<<40 || nsec >= 1e9 {
		return 0
	}
	return int64(sec*1000 + nsec/1e6)
}

func allowed(c lf.FeedConfig) map[netip.Addr]bool {
	clients := map[netip.Addr]bool{}
	for _, ip := range c.Clients {
		clients[ip] = true
	}
	return clients
}

func drain(c lf.FeedConfig, recv receive, j *lf.Journal, prev int64) error {
	raw, control := make([]byte, 8192), make([]byte, 128)
	clients := allowed(c)
	var wire int
	for range 8192 {
		n, k, flags, from, err := recv(raw, control)
		if err == syscall.EAGAIN {
			return nil
		}
		// ENOBUFS, invalid ancillary data and truncated datagrams invalidate
		// this entire stream. New subscriptions never resume its sequence.
		sender, ok := from.(*syscall.SockaddrNetlink)
		if err != nil || !ok || sender.Pid != 0 || sender.Family != syscall.AF_NETLINK || flags != 0 || n < 20 || n > len(raw) || k < 0 || k > len(control) {
			return lf.ErrSnapshot
		}
		kind := binary.NativeEndian.Uint16(raw[4:])
		if !(kind == 0x100 && sender.Groups == newGroup || kind == 0x102 && sender.Groups == destroyGroup) {
			return lf.ErrSnapshot
		}
		// A kernel multicast triggered by an explicit deletion carries the
		// requester's port ID in nlmsg_pid. Only normalize that field on
		// DESTROY after authenticating the actual kernel sender and group.
		if kind == 0x102 {
			clear(raw[12:16])
		}
		match, e := lf.InZone(raw[:n], c.Zone)
		if e != nil {
			return e
		}
		if !match {
			continue
		}
		// Some Linux netlink paths do not provide SCM_TIMESTAMPNS. In
		// that case this is only an observation within the current cut.
		// Never authorize classifier evidence using this time as a birth.
		at := timestamp(control[:k])
		if k == 0 {
			at = j.UntilMS
		}
		msg, e := lf.ParseNotification(raw[:n], c.Zone)
		wire += n
		if e != nil || !clients[msg.Tuple.Source.Addr()] || at <= prev || at > j.UntilMS || len(j.Events) >= 4096 || wire > 1<<20 || j.Through == ^uint64(0) {
			return lf.ErrSnapshot
		}
		if m := len(j.Events); m > 0 && j.Events[m-1].AtMS > at {
			return lf.ErrSnapshot
		}
		j.Through++
		j.Events = append(j.Events, lf.Event{Number: j.Through, AtMS: at, ObservationOnly: k == 0, Message: append([]byte(nil), raw[:n]...)})
	}
	return lf.ErrSnapshot
}
