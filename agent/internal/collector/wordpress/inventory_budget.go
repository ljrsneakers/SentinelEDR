package wordpress

// inventory_budget.go sizes a CMS version inventory snapshot to the offline
// buffer's event budget (D-46). Keep in sync with eyoucms/inventory_budget.go;
// the two collectors cannot share an unexported helper across packages.

import (
	"errors"
	"sort"

	"github.com/sentineledr/agent/internal/collector/cmsinventory"
	"github.com/sentineledr/agent/internal/core/buffer"
	"github.com/sentineledr/agent/internal/model"
)

// errInventoryBudget reports that not even an empty snapshot of the ecosystem
// fits the event budget, so there is nothing that could be delivered.
var errInventoryBudget = errors.New("wordpress: inventory exceeds event budget")

// inventoryOffer returns the inventory event to offer for snapshot and the
// digest identifying exactly that event.
//
// A snapshot that fits buffer.Admissible is offered unchanged. Otherwise the
// event would be refused by the pipeline (and, before that pre-check existed,
// discarded by the buffer after its digest was already recorded), so the
// largest admissible subset in budget order is offered instead, marked
// Complete=false. That is the existing Center contract for a partial census:
// its components are added as positive vulnerability facts, but the snapshot
// can never close facts it does not mention, so truncation cannot erase a
// vulnerability the agent no longer reports. The schema has no separate
// truncation field, and adding one would break the Center's exact-key evidence
// read, so Complete=false is the truncation indicator.
//
// Budget order keeps the cheapest components first, measured by their encoded
// JSON size, with the canonical (InstanceKey, Name, Version, Kind) identity as
// the tie-break. Extension names and versions come from site-writable files,
// so an order that favoured a position (a site root that sorts first, discovery
// order) would let one hostile site inflate its own entries to push every other
// site's extensions out of the snapshot. Under cheapest-first the inflated
// entries are the ones dropped: an entry is dropped only when the entries
// ordered before it, none larger than it, overflow the budget, and with at most
// cmsinventory.MaxExtensionComponents entries that requires entries of several
// hundred bytes each, several times a normal plugin record. The order is total,
// so an unchanged inventory always yields the same subset and digest and is not
// offered again, while a change that alters the kept subset (including a
// dropped entry becoming cheap enough to fit) changes the digest and is offered.
func inventoryOffer(snapshot cmsinventory.Snapshot) (model.Event, string, error) {
	event, digest, err := cmsinventory.Event(snapshot)
	if err != nil {
		return model.Event{}, "", err
	}
	if buffer.Admissible(event) {
		return event, digest, nil
	}
	ordered := inventoryBudgetOrder(snapshot.Components)
	fits := func(keep int) (model.Event, string, bool) {
		event, digest, err := cmsinventory.Event(cmsinventory.Snapshot{
			Ecosystem: snapshot.Ecosystem, Components: ordered[:keep], Complete: false,
		})
		return event, digest, err == nil && buffer.Admissible(event)
	}
	best, bestDigest, ok := fits(0)
	if !ok {
		return model.Event{}, "", errInventoryBudget
	}
	// Admissibility is monotone in the prefix length (every counted byte, value
	// and encoded byte only grows), so a binary search finds the largest
	// admissible prefix: fits(lo) holds and fits(hi) does not.
	lo, hi := 0, len(ordered)
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		if event, digest, ok := fits(mid); ok {
			lo, best, bestDigest = mid, event, digest
		} else {
			hi = mid
		}
	}
	return best, bestDigest, nil
}

// inventoryBudgetOrder returns a copy of components in budget order.
func inventoryBudgetOrder(components []cmsinventory.Component) []cmsinventory.Component {
	type ranked struct {
		component cmsinventory.Component
		cost      int
	}
	order := make([]ranked, len(components))
	for i, component := range components {
		order[i] = ranked{component: component, cost: inventoryComponentCost(component)}
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		switch {
		case a.cost != b.cost:
			return a.cost < b.cost
		case a.component.InstanceKey != b.component.InstanceKey:
			return a.component.InstanceKey < b.component.InstanceKey
		case a.component.Name != b.component.Name:
			return a.component.Name < b.component.Name
		case a.component.Version != b.component.Version:
			return a.component.Version < b.component.Version
		default:
			return a.component.Kind < b.component.Kind
		}
	})
	out := make([]cmsinventory.Component, len(order))
	for i := range order {
		out[i] = order[i].component
	}
	return out
}

// inventoryComponentCost approximates a component's encoded JSON size. It only
// ranks components; buffer.Admissible alone decides what fits.
func inventoryComponentCost(component cmsinventory.Component) int {
	return inventoryJSONStringCost(component.Name) + inventoryJSONStringCost(component.Version) +
		inventoryJSONStringCost(component.Kind) + inventoryJSONStringCost(component.InstanceKey) +
		inventoryJSONStringCost(component.SiteRoot)
}

func inventoryJSONStringCost(value string) int {
	cost := 2
	for i := 0; i < len(value); i++ {
		switch b := value[i]; {
		case b == '<' || b == '>' || b == '&' || b < 0x20:
			cost += 6
		case b == '"' || b == '\\':
			cost += 2
		default:
			cost++
		}
	}
	return cost
}
