package socks5

import (
	"container/list"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Resolver looks names up; *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Cache defaults.
const (
	DefaultCacheTTL         = time.Minute
	DefaultCacheNegativeTTL = 5 * time.Second
	DefaultCacheSize        = 4096
	DefaultLookupTimeout    = 10 * time.Second
)

// CacheOptions configure a Cache. Zero fields take the defaults; a negative
// TTL or NegativeTTL turns that kind of caching off.
type CacheOptions struct {
	// TTL is how long a successful answer is kept. Go's resolver does not
	// expose record TTLs, so one TTL applies to every name.
	TTL time.Duration
	// NegativeTTL is how long a "no such host" answer is kept. Timeouts and
	// other temporary failures are never cached.
	NegativeTTL time.Duration
	// Size bounds the number of names kept; the least recently used goes
	// first.
	Size int
	// LookupTimeout bounds one lookup, which concurrent callers for the
	// same name share.
	LookupTimeout time.Duration
	// Resolver defaults to net.DefaultResolver, which honours /etc/hosts
	// and the system's resolver configuration.
	Resolver Resolver
}

// Cache is a DNS cache with one in-flight lookup per name. It is safe for
// concurrent use and meant to be shared by every proxy in a process.
type Cache struct {
	opt CacheOptions
	now func() time.Time

	mu       sync.Mutex
	entries  map[string]*list.Element // of *entry
	lru      *list.List               // front is most recently used
	inflight map[string]*lookup
}

type entry struct {
	host    string
	addrs   []netip.Addr
	err     error // a cached "not found"
	expires time.Time
}

type lookup struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

// NewCache returns an empty cache.
func NewCache(opt CacheOptions) *Cache {
	if opt.TTL == 0 {
		opt.TTL = DefaultCacheTTL
	}
	if opt.NegativeTTL == 0 {
		opt.NegativeTTL = DefaultCacheNegativeTTL
	}
	if opt.Size <= 0 {
		opt.Size = DefaultCacheSize
	}
	if opt.LookupTimeout <= 0 {
		opt.LookupTimeout = DefaultLookupTimeout
	}
	if opt.Resolver == nil {
		opt.Resolver = net.DefaultResolver
	}
	return &Cache{
		opt: opt, now: time.Now,
		entries: map[string]*list.Element{}, lru: list.New(), inflight: map[string]*lookup{},
	}
}

// Lookup returns the addresses of host, from the cache when it holds a
// fresh answer. An IP literal is returned as is.
func (c *Cache) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	key := strings.ToLower(host)

	c.mu.Lock()
	if el, ok := c.entries[key]; ok {
		e := el.Value.(*entry)
		if c.now().Before(e.expires) {
			c.lru.MoveToFront(el)
			c.mu.Unlock()
			return e.addrs, e.err
		}
		c.removeLocked(el)
	}
	l, ok := c.inflight[key]
	if !ok {
		l = &lookup{done: make(chan struct{})}
		c.inflight[key] = l
		go c.resolve(key, l)
	}
	c.mu.Unlock()

	select {
	case <-l.done:
		return l.addrs, l.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// resolve runs one shared lookup, on its own timeout so that the caller
// that started it giving up does not fail the others.
func (c *Cache) resolve(host string, l *lookup) {
	ctx, cancel := context.WithTimeout(context.Background(), c.opt.LookupTimeout)
	addrs, err := c.opt.Resolver.LookupNetIP(ctx, "ip", host)
	cancel()
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	if err == nil && len(addrs) == 0 {
		err = &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	l.addrs, l.err = addrs, err

	var ttl time.Duration
	var dnsErr *net.DNSError
	switch {
	case err == nil:
		ttl = c.opt.TTL
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		ttl = c.opt.NegativeTTL
	}
	c.mu.Lock()
	delete(c.inflight, host)
	if ttl > 0 {
		if el, ok := c.entries[host]; ok {
			c.removeLocked(el)
		}
		c.entries[host] = c.lru.PushFront(&entry{host: host, addrs: addrs, err: err, expires: c.now().Add(ttl)})
		for c.lru.Len() > c.opt.Size {
			c.removeLocked(c.lru.Back())
		}
	}
	c.mu.Unlock()
	close(l.done)
}

// Forget drops host from the cache, for example after none of its
// addresses answered.
func (c *Cache) Forget(host string) {
	key := strings.ToLower(host)
	c.mu.Lock()
	if el, ok := c.entries[key]; ok {
		c.removeLocked(el)
	}
	c.mu.Unlock()
}

// Len is the number of names cached.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

func (c *Cache) removeLocked(el *list.Element) {
	delete(c.entries, el.Value.(*entry).host)
	c.lru.Remove(el)
}
