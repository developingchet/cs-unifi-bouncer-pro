package firewall

import (
	"strings"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

func cacheKey(site, name string) string {
	return site + "\x00" + name
}

func cacheName(key string) string {
	if i := strings.IndexByte(key, 0); i >= 0 {
		return key[i+1:]
	}
	return key
}

func getCachedPolicy(store storage.Store, site, name string) (*storage.PolicyRecord, error) {
	return store.GetPolicy(cacheKey(site, name))
}

func setCachedPolicy(store storage.Store, site, name string, rec storage.PolicyRecord) error {
	return store.SetPolicy(cacheKey(site, name), rec)
}

func deleteCachedPolicy(store storage.Store, site, name string) error {
	return store.DeletePolicy(cacheKey(site, name))
}
