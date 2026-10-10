package lifecycle

import (
	"reflect"
	"testing"
)

func voters(ids ...uint64) View {
	v := View{Commit: 10}
	for _, id := range ids {
		v.Members = append(v.Members, Member{ID: id, Match: 10})
	}
	return v
}
func TestPlanBoundaries(t *testing.T) {
	ready := map[int]bool{0: true, 1: true, 2: true, 3: true, 4: true}
	exists := map[int]bool{}
	cases := []struct {
		name        string
		want, count int
		ids         []uint64
		view        View
		kind        string
		bad         bool
	}{
		{"allocate one", 5, 3, []uint64{1, 2, 3}, voters(1, 2, 3), Save, false},
		{"register before Pod", 5, 3, []uint64{1, 2, 3, 4}, voters(1, 2, 3), Add, false},
		{"missing core", 5, 3, []uint64{1, 2, 3}, voters(1, 2), "", true},
		{"unmanaged member", 5, 3, []uint64{1, 2, 3}, voters(1, 2, 3, 8), "", true},
		{"remove before Pod", 3, 5, []uint64{1, 2, 3, 4, 5}, voters(1, 2, 3, 4, 5), Remove, false},
		{"even target", 4, 3, []uint64{1, 2, 3}, voters(1, 2, 3), "", true},
		{"lost add response", 5, 3, []uint64{1, 2, 3, 4}, View{Commit: 10, Members: append(voters(1, 2, 3).Members, Member{ID: 4, Learner: true})}, Ensure, false},
		{"catchup first", 5, 4, []uint64{1, 2, 3, 4}, View{Commit: 10, Members: append(voters(1, 2, 3).Members, Member{ID: 4, Learner: true, Match: 9})}, Wait, false},
		{"promote one", 5, 4, []uint64{1, 2, 3, 4}, View{Commit: 10, Members: append(voters(1, 2, 3).Members, Member{ID: 4, Learner: true, Match: 10})}, Promote, false},
		{"reverse pending learner", 3, 4, []uint64{1, 2, 3, 4}, View{Commit: 10, Members: append(voters(1, 2, 3).Members, Member{ID: 4, Learner: true})}, Remove, false},
		{"replace retired identity", 5, 3, []uint64{1, 2, 3, 4}, View{Commit: 10, Members: voters(1, 2, 3).Members, Retired: []uint64{4, 5}}, Save, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, e := Plan(c.want, c.count, c.ids, c.view, ready, exists)
			if (e != nil) != c.bad {
				t.Fatalf("unexpected error %v", e)
			}
			if !c.bad && s.Kind != c.kind {
				t.Fatalf("got %s want %s", s.Kind, c.kind)
			}
		})
	}
}
func TestThreeFiveThreeFiveOneAtATime(t *testing.T) {
	ids := []uint64{1, 2, 3}
	count := 3
	v := voters(1, 2, 3)
	ready := map[int]bool{0: true, 1: true, 2: true}
	exists := map[int]bool{}
	var addIDs []uint64
	var removals []uint64
	for _, want := range []int{5, 3, 5} {
		stable := false
		for round := 0; round < 40; round++ {
			s, e := Plan(want, count, ids, v, ready, exists)
			if e != nil {
				t.Fatal(e)
			}
			switch s.Kind {
			case Save:
				ids = s.IDs
			case Add:
				addIDs = append(addIDs, s.ID)
				v.Members = append(v.Members, Member{ID: s.ID, Learner: true})
			case Ensure:
				delta := s.Count - count
				if delta != 1 && delta != -1 {
					t.Fatal("bulk Pod mutation")
				}
				count = s.Count
				ready[count-1] = true
			case Wait:
				for i := range v.Members {
					v.Members[i].Match = v.Commit
				}
			case Promote:
				for i := range v.Members {
					if v.Members[i].ID == s.ID {
						v.Members[i].Learner = false
					}
				}
			case Remove:
				removals = append(removals, s.ID)
				v.Retired = append(v.Retired, s.ID)
				for i, m := range v.Members {
					if m.ID == s.ID {
						v.Members = append(v.Members[:i], v.Members[i+1:]...)
						break
					}
				}
			case Stable:
				stable = true
			}
			if stable {
				break
			}
		}
		if !stable || count != want {
			t.Fatal("did not converge", want, count)
		}
	}
	if !reflect.DeepEqual(addIDs, []uint64{4, 5, 6, 7}) || !reflect.DeepEqual(removals, []uint64{5, 4}) {
		t.Fatal("IDs reused or order unsafe", addIDs, removals)
	}
}
func TestRetiredPodMustDisappearBeforeReuse(t *testing.T) {
	view := voters(1, 2, 3)
	view.Retired = []uint64{4}
	ids := []uint64{1, 2, 3, 4}
	s, e := Plan(5, 3, ids, view, nil, map[int]bool{3: true})
	if e != nil || s.Kind != Wait {
		t.Fatal(s, e)
	}
	s, e = Plan(3, 3, ids, view, nil, map[int]bool{3: true})
	if e != nil || s.Kind != Wait {
		t.Fatal(s, e)
	}
}

func TestShrinkRequiresHealthyRetainedPods(t *testing.T) {
	ready := map[int]bool{0: true, 1: true, 2: true, 4: true}
	s, e := Plan(3, 5, []uint64{1, 2, 3, 4, 5}, voters(1, 2, 3, 4, 5), ready, nil)
	if e != nil || s.Kind != Wait {
		t.Fatal("removed healthy voter while retained Pod unhealthy", s, e)
	}
}
