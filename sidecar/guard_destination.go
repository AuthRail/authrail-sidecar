package sidecar

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

var destinationHostname = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var destinationPath = regexp.MustCompile(`^/(?:[A-Za-z0-9_~.-]+/?)*$`)
var destinationPolicy = regexp.MustCompile(`^https://(\*\.)?([^/]+)(/.*)?$`)
var destinationSpelling = regexp.MustCompile(`^https://([^/?#]+)([^?#]*)(?:\?[^#]*)?$`)

type webDestination struct {
	host, path string
	subdomains bool
}

func validDestinationPath(path string) bool {
	if !destinationPath.MatchString(path) {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}
func parseDestinationPolicy(value string) (webDestination, bool) {
	match := destinationPolicy.FindStringSubmatch(value)
	if len(value) > 500 || match == nil || len(match[2]) > 253 || !destinationHostname.MatchString(match[2]) {
		return webDestination{}, false
	}
	path := match[3]
	if path == "" {
		path = "/"
	}
	if !validDestinationPath(path) {
		return webDestination{}, false
	}
	path = strings.TrimSuffix(path, "/")
	if path == "" {
		path = "/"
	}
	canonical := "https://" + match[1] + match[2]
	if path != "/" {
		canonical += path
	}
	return webDestination{match[2], path, match[1] != ""}, canonical == value
}
func validDestinationComparison(node condition) (string, bool) {
	var value string
	if node.Right.Kind != "literal" || json.Unmarshal(node.Right.Value, &value) != nil {
		return "", false
	}
	_, valid := parseDestinationPolicy(value)
	return value, valid
}
func matchesDestinationV1(value, policy string) bool {
	allowed, valid := parseDestinationPolicy(policy)
	if !valid || len(value) > 8192 {
		return false
	}
	for _, char := range value {
		if char <= 32 || char >= 127 || char == '\\' {
			return false
		}
	}
	spelling := destinationSpelling.FindStringSubmatch(value)
	if spelling == nil || strings.Contains(spelling[1], "@") {
		return false
	}
	path := spelling[2]
	if path == "" {
		path = "/"
	}
	if !validDestinationPath(path) {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	if parsed.Port() != "" && parsed.Port() != "443" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if len(host) > 253 || !destinationHostname.MatchString(host) {
		return false
	}
	// A dangling colon is not a valid explicit port.
	if strings.Contains(parsed.Host, ":") && !strings.HasSuffix(parsed.Host, ":443") {
		return false
	}
	hostMatches := host == allowed.host || (allowed.subdomains && strings.HasSuffix(host, "."+allowed.host))
	return hostMatches && (allowed.path == "/" || path == allowed.path || strings.HasPrefix(path, allowed.path+"/"))
}
