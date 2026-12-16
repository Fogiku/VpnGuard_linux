package main

import "time"

const discordMediaTTL = 24 * time.Hour

func (m *zapret2) mediaNetwork() string {
	return serviceHash(m.armFile(), cfg("zapret.hosts", ""), cfg("zapret.exclude", ""), cfg(strictQueueKey, "false"), cfg("zapret.limitWgMSS", "false"), cfg("net.pinFlows", "false"))
}
func (s zStrategy) mediaRevision(network string) string {
	return serviceHash("discord-media-v1", network, s.Name, s.Args)
}
func recentMedia(at, now time.Time) bool {
	return !at.IsZero() && !at.After(now) && now.Sub(at) < discordMediaTTL
}
