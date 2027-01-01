package release

import (
	"cmp"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

type producer struct {
	app, stage string
	wave       int
	keys       map[string]bool
}
type use struct {
	wave     int
	consumer doc
}
type binding struct {
	app, revision string
	id            identity
}

func identify(m doc) identity {
	return identity{field(m, "namespace"), field(m, "kind"), field(m, "name")}
}
func bind(m doc) binding { return binding{field(m, "application"), field(m, "revision"), identify(m)} }
func inventory(index, delivery doc, records []record, order map[string]int) doc {
	decisions := map[identity]doc{}
	for _, d := range rows(delivery["inputs"]) {
		id := identify(d)
		require(decisions[id] == nil, "duplicate input")
		decisions[id] = d
	}
	contracts := map[binding]doc{}
	for _, c := range optional(delivery, "contracts") {
		b := bind(c)
		require(contracts[b] == nil, "duplicate contract")
		contracts[b] = c
	}
	producers := map[identity]producer{}
	uses := map[identity][]use{}
	selected := map[binding]string{}
	for _, r := range records {
		app, rev, stage := field(r.row, "application"), field(r.row, "revision"), field(r.row, "stage")
		m := r.obj
		meta := object(m["metadata"])
		ns := namespace(r)
		name := ""
		if has(meta, "name") {
			name = field(meta, "name")
			require(dns.MatchString(name), "invalid resource name")
		} else {
			name = field(meta, "generateName")
			require(dns.MatchString(name+"0"), "invalid generated name")
		}
		id := identity{ns, field(m, "kind"), name}
		require(dns.MatchString(ns) && order[stage] > 0, "unknown namespace or stage")
		wave, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(value(object(value(meta, "annotations", doc{})), "argocd.argoproj.io/sync-wave", "0"))))
		require(err == nil, "invalid sync wave")
		if has(meta, "name") {
			b := binding{app, rev, id}
			require(selected[b] == "", "duplicate selected producer")
			selected[b] = stage
		}
		if id.kind == "Secret" || id.kind == "ConfigMap" {
			require(producers[id].app == "" && has(meta, "name"), "ambiguous producer")
			keys := map[string]bool{}
			for _, k := range []string{"data", "binaryData", "stringData"} {
				for key := range object(value(m, k, doc{})) {
					keys[key] = true
				}
			}
			producers[id] = producer{app, stage, wave, keys}
		}
		for _, ref := range references(ns, m) {
			keys := ref.keys
			if ref.whole {
				for b := range contracts {
					if b.app == app && b.id == ref.id {
						contract := contracts[binding{app, rev, ref.id}]
						extra := list(contract["keys"])
						require(len(extra) > 0, "missing component contract")
						for _, v := range extra {
							s, ok := v.(string)
							require(ok && keyRE.MatchString(s), "invalid contract key")
							keys = append(keys, s)
						}
						slices.Sort(keys)
						keys = slices.Compact(keys)
						break
					}
				}
			}
			c := doc{"application": app, "revision": rev, "namespace": ns, "kind": id.kind, "name": name, "stage": stage, "keys": keys, "wholeObject": ref.whole, "optional": ref.optional}
			uses[ref.id] = append(uses[ref.id], use{wave, c})
		}
	}
	requirements, gates := []doc{}, []doc{}
	ids := slices.SortedFunc(maps.Keys(uses), func(a, b identity) int {
		return cmp.Or(cmp.Compare(a.ns, b.ns), cmp.Compare(a.kind, b.kind), cmp.Compare(a.name, b.name))
	})
	for _, id := range ids {
		consumers := external(uses[id], producers[id], order)
		if len(consumers) == 0 {
			continue
		}
		d := decisions[id]
		deadline := field(consumers[0], "stage")
		stage := deadline
		if has(d, "stage") {
			stage = field(d, "stage")
		}
		require(order[stage] > 0 && order[stage] <= order[deadline], "late input")
		keys := map[string]bool{}
		whole, opt := false, true
		for _, c := range consumers {
			for _, k := range c["keys"].([]string) {
				keys[k] = true
			}
			whole = whole || c["wholeObject"] == true
			opt = opt && c["optional"] == true
		}
		row := doc{"namespace": id.ns, "kind": id.kind, "name": id.name, "consumers": consumers, "stage": stage, "deadline": deadline, "wholeObject": whole, "optional": opt, "keys": append([]string{}, slices.Sorted(maps.Keys(keys))...), "role": field(d, "role"), "procedure": field(d, "procedure")}
		if has(d, "source") {
			require((d["source"] == "external" || d["source"] == "generated") && !has(d, "producer"), "invalid input source")
			row["source"] = d["source"]
		}
		if has(d, "producer") || has(d, "producerStage") || has(d, "readiness") {
			p := object(d["producer"])
			ps := selected[bind(p)]
			require(len(p) == 5 && ps != "" && value(d, "producerStage", ps) == ps && order[ps] < order[deadline], "invalid controller binding")
			row["producer"], row["producerStage"], row["readiness"] = p, ps, field(d, "readiness")
			gates = append(gates, row)
		} else {
			requirements = append(requirements, row)
		}
	}
	for _, group := range [][]doc{requirements, gates} {
		slices.SortStableFunc(group, func(a, b doc) int { return order[field(a, "stage")] - order[field(b, "stage")] })
	}
	return doc{"release": doc{"deployRevision": index["deployRevision"], "payloadDigest": digest(encode(index)), "target": index["target"]}, "applications": index["applications"], "requirements": requirements, "controllerReadiness": gates}
}
func external(uses []use, p producer, order map[string]int) []doc {
	var result []doc
	for _, u := range uses {
		c := u.consumer
		stage := field(c, "stage")
		if p.app != "" && (order[p.stage] < order[stage] || p.app == c["application"] && p.stage == stage && p.wave <= u.wave) {
			for _, k := range c["keys"].([]string) {
				require(p.keys[k] || c["optional"] == true, "missing producer key")
			}
			continue
		}
		result = append(result, c)
	}
	slices.SortFunc(result, func(a, b doc) int {
		if diff := order[field(a, "stage")] - order[field(b, "stage")]; diff != 0 {
			return diff
		}
		for _, k := range []string{"application", "revision", "namespace", "kind", "name"} {
			if diff := cmp.Compare(field(a, k), field(b, k)); diff != 0 {
				return diff
			}
		}
		return cmp.Or(slices.Compare(a["keys"].([]string), b["keys"].([]string)), cmp.Compare(fmt.Sprint(a["wholeObject"]), fmt.Sprint(b["wholeObject"])), cmp.Compare(fmt.Sprint(a["optional"]), fmt.Sprint(b["optional"])))
	})
	return slices.CompactFunc(result, func(a, b doc) bool { return reflect.DeepEqual(a, b) })
}
