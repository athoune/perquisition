// Service and check declarations of SPECS.md §6.27.
//
// A registration is published by *shape*, not by body. A script check's argv is
// arbitrary code and carries credentials more often than not, a check `header`
// is where a bearer token lives in practice, and a service `meta` is an
// arbitrary bag: the executable, the header names and the meta keys are the
// audit facts, and the values are the operator's.
package consul

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/hclconf"
)

// isServiceKey reports the four top-level keys that declare registrations
// rather than settings. flatten() keeps them out of the scalar merge: they
// accumulate across files, so they have no winner to compute.
func isServiceKey(k string) bool {
	switch k {
	case "service", "services", "check", "checks":
		return true
	}
	return false
}

// extractRegistrations reads one file's declarations. A `service` key that is
// not a block, or a `services` key that is not a list of blocks, is a file
// Consul would refuse: the whole file is unparsable rather than silently
// missing a registration.
func extractRegistrations(o hclconf.Body, path string) ([]service, []check, error) {
	services := []service{}
	checks := []check{}

	for _, v := range o["service"] {
		if v.Kind != hclconf.KindObject {
			return nil, nil, fmt.Errorf("`service` is not a block")
		}
		svc, err := buildService(v.Obj, path)
		if err != nil {
			return nil, nil, err
		}
		services = append(services, svc)
	}
	for _, v := range o["services"] {
		if v.Kind != hclconf.KindList {
			return nil, nil, fmt.Errorf("`services` is not a list of blocks")
		}
		for _, item := range v.List {
			if item.Kind != hclconf.KindObject {
				return nil, nil, fmt.Errorf("`services` holds a non-block element")
			}
			svc, err := buildService(item.Obj, path)
			if err != nil {
				return nil, nil, err
			}
			services = append(services, svc)
		}
	}
	for _, v := range o["check"] {
		if v.Kind != hclconf.KindObject {
			return nil, nil, fmt.Errorf("`check` is not a block")
		}
		c, err := buildCheck(v.Obj, path)
		if err != nil {
			return nil, nil, err
		}
		checks = append(checks, c)
	}
	for _, v := range o["checks"] {
		if v.Kind != hclconf.KindList {
			return nil, nil, fmt.Errorf("`checks` is not a list of blocks")
		}
		for _, item := range v.List {
			if item.Kind != hclconf.KindObject {
				return nil, nil, fmt.Errorf("`checks` holds a non-block element")
			}
			c, err := buildCheck(item.Obj, path)
			if err != nil {
				return nil, nil, err
			}
			checks = append(checks, c)
		}
	}
	return services, checks, nil
}

func buildService(o hclconf.Body, path string) (service, error) {
	svc := service{
		SourcePath: path,
		Tags:       []string{},
		MetaKeys:   []string{},
		Checks:     []check{},
	}
	svc.Name = scalarAt(o, "name")
	svc.ID = scalarAt(o, "id")
	svc.Address = scalarAt(o, "address")

	if v, ok := single(o, "port"); ok {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return service{}, fmt.Errorf("service port %q is not an integer", v)
		}
		svc.Port = &n
	}

	for _, v := range o["tags"] {
		switch v.Kind {
		case hclconf.KindList:
			for _, item := range v.List {
				if item.Kind != hclconf.KindScalar {
					return service{}, fmt.Errorf("a service tag is not a scalar")
				}
				svc.Tags = append(svc.Tags, item.Scalar)
			}
		case hclconf.KindScalar:
			svc.Tags = append(svc.Tags, v.Scalar)
		}
	}
	for _, v := range o["meta"] {
		if v.Kind != hclconf.KindObject {
			continue
		}
		for k := range v.Obj {
			svc.MetaKeys = append(svc.MetaKeys, k)
		}
	}

	for _, v := range o["check"] {
		if v.Kind != hclconf.KindObject {
			return service{}, fmt.Errorf("service %q has a `check` that is not a block", nameOrEmpty(svc.Name))
		}
		c, err := buildCheck(v.Obj, path)
		if err != nil {
			return service{}, err
		}
		c.ServiceName = svc.Name
		svc.Checks = append(svc.Checks, c)
	}
	for _, v := range o["checks"] {
		if v.Kind != hclconf.KindList {
			return service{}, fmt.Errorf("service %q has `checks` that is not a list", nameOrEmpty(svc.Name))
		}
		for _, item := range v.List {
			if item.Kind != hclconf.KindObject {
				return service{}, fmt.Errorf("service %q has a non-block check", nameOrEmpty(svc.Name))
			}
			c, err := buildCheck(item.Obj, path)
			if err != nil {
				return service{}, err
			}
			c.ServiceName = svc.Name
			svc.Checks = append(svc.Checks, c)
		}
	}
	return svc, nil
}

// buildCheck derives the kind from the keys the block sets. `unknown` when it
// sets none of them, rather than a guess from the check's name: a check named
// "http health" that runs a script is a real configuration.
func buildCheck(o hclconf.Body, path string) (check, error) {
	c := check{
		SourcePath: path,
		Kind:       "unknown",
		HeaderKeys: []string{},
	}
	c.Name = scalarAt(o, "name")
	c.Interval = scalarAt(o, "interval")
	c.Timeout = scalarAt(o, "timeout")
	c.Notes = scalarAt(o, "notes")
	if v, ok := single(o, "tls_skip_verify"); ok {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return check{}, fmt.Errorf("tls_skip_verify %q is not a boolean", v)
		}
		c.TLSSkipVerify = &b
	}
	for _, v := range o["header"] {
		if v.Kind != hclconf.KindObject {
			return check{}, fmt.Errorf("a check `header` is not a block")
		}
		for k := range v.Obj {
			c.HeaderKeys = append(c.HeaderKeys, k)
		}
	}

	switch {
	case has(o, "http"):
		c.Kind = "http"
		c.Target = redactedTarget(o, "http")
	case has(o, "tcp"):
		c.Kind = "tcp"
		c.Target = scalarAt(o, "tcp")
	case has(o, "grpc"):
		c.Kind = "grpc"
		c.Target = scalarAt(o, "grpc")
	case has(o, "ttl"):
		// A TTL check has no address: the value is the deadline it refreshes.
		c.Kind = "ttl"
		c.Target = scalarAt(o, "ttl")
	case has(o, "script") || has(o, "args"):
		c.Kind = "script"
		program, count := scriptShape(o)
		c.Program = program
		c.ArgsCount = count
	case has(o, "docker_container_id"):
		c.Kind = "docker"
		c.Target = scalarAt(o, "docker_container_id")
	case has(o, "alias_service"):
		c.Kind = "alias"
		c.Target = scalarAt(o, "alias_service")
	case has(o, "alias_node"):
		c.Kind = "alias"
		c.Target = scalarAt(o, "alias_node")
	}
	return c, nil
}

// scriptShape publishes the executable and the argument count. The argv itself
// is never published: it is arbitrary code, and it is where a token ends up.
func scriptShape(o hclconf.Body) (*string, *int) {
	if args, ok := o["args"]; ok {
		for _, v := range args {
			if v.Kind != hclconf.KindList || len(v.List) == 0 {
				continue
			}
			program := ""
			if v.List[0].Kind == hclconf.KindScalar {
				program = v.List[0].Scalar
			}
			count := len(v.List) - 1
			return &program, &count
		}
	}
	if script, ok := single(o, "script"); ok {
		fields := strings.Fields(script)
		program := ""
		count := 0
		if len(fields) > 0 {
			program = fields[0]
			count = len(fields) - 1
		}
		return &program, &count
	}
	return nil, nil
}

// redactedTarget publishes an address with its userinfo removed: a check URL
// that carries `user:pass@` is the §6.22 ProxyPass case, and its absence is the
// fact, not its value.
func redactedTarget(o hclconf.Body, key string) *string {
	v, ok := single(o, key)
	if !ok {
		return nil
	}
	clean, _ := redactUserinfo(v)
	return &clean
}

func redactUserinfo(s string) (string, bool) {
	scheme := strings.Index(s, "://")
	if scheme < 0 {
		return s, false
	}
	rest := s[scheme+3:]
	end := strings.IndexAny(rest, "/?#")
	authority, tail := rest, ""
	if end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return s, false
	}
	return s[:scheme+3] + authority[at+1:] + tail, true
}

// scalarAt returns the last scalar occurrence of a key, or nil.
func scalarAt(o hclconf.Body, key string) *string {
	var out *string
	for _, v := range o[key] {
		if v.Kind == hclconf.KindScalar {
			s := v.Scalar
			out = &s
		}
	}
	return out
}

func single(o hclconf.Body, key string) (string, bool) {
	var out string
	found := false
	for _, v := range o[key] {
		if v.Kind == hclconf.KindScalar {
			out = v.Scalar
			found = true
		}
	}
	return out, found
}

// has reports whether a key is present at all, whatever its shape: a check's
// `args` is a list, and a presence test that only looked at scalars would read a
// script check as an unknown one.
func has(o hclconf.Body, key string) bool {
	_, ok := o[key]
	return ok
}

func nameOrEmpty(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
