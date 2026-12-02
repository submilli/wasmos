//! Which blocks of a function are on a cycle: what runs again and again, where work added to
//! the normal path costs the most (`flow`).

/// For each node of the graph `succs`, whether it lies on a cycle: whether it is in a
/// strongly connected component of more than one node, or has an edge to itself. Tarjan's
/// algorithm, with an explicit stack: a function can have tens of thousands of blocks.
pub fn on_cycle(succs: &[Vec<usize>]) -> Vec<bool> {
    const UNSEEN: usize = usize::MAX;
    let n = succs.len();
    let mut index = vec![UNSEEN; n];
    let mut low = vec![0; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut cyclic = vec![false; n];
    let mut next = 0;
    // (node, position in its successor list)
    let mut work: Vec<(usize, usize)> = Vec::new();

    for root in 0..n {
        if index.get(root).copied() != Some(UNSEEN) {
            continue;
        }
        work.push((root, 0));
        while let Some(&mut (v, ref mut at)) = work.last_mut() {
            if *at == 0 && index.get(v).copied() == Some(UNSEEN) {
                set(&mut index, v, next);
                set(&mut low, v, next);
                next = next.saturating_add(1);
                stack.push(v);
                set(&mut on_stack, v, true);
            }
            let edges = succs.get(v).map_or(&[][..], Vec::as_slice);
            if let Some(&w) = edges.get(*at) {
                *at = at.saturating_add(1);
                if w == v {
                    set(&mut cyclic, v, true);
                }
                match index.get(w).copied() {
                    Some(UNSEEN) => work.push((w, 0)),
                    Some(w_index) if on_stack.get(w).copied() == Some(true) => {
                        let lowest = get(&low, v).min(w_index);
                        set(&mut low, v, lowest);
                    }
                    _ => {}
                }
                continue;
            }
            // Every edge of `v` followed: close its component if it is the root of one.
            work.pop();
            if let Some(&(parent, _)) = work.last() {
                let lowest = get(&low, parent).min(get(&low, v));
                set(&mut low, parent, lowest);
            }
            if get(&low, v) == get(&index, v) {
                let mut component = Vec::new();
                while let Some(w) = stack.pop() {
                    set(&mut on_stack, w, false);
                    component.push(w);
                    if w == v {
                        break;
                    }
                }
                if component.len() > 1 {
                    for w in component {
                        set(&mut cyclic, w, true);
                    }
                }
            }
        }
    }
    cyclic
}

fn get(values: &[usize], at: usize) -> usize {
    values.get(at).copied().unwrap_or(0)
}

fn set<T>(values: &mut [T], at: usize, value: T) {
    if let Some(slot) = values.get_mut(at) {
        *slot = value;
    }
}

#[cfg(test)]
mod tests {
    use super::on_cycle;

    #[test]
    fn finds_the_blocks_of_loops_and_only_those() {
        // 0 -> 1 -> 2 -> 1 (a loop of two), 2 -> 3, 3 -> 3 (a loop of one), 3 -> 4.
        let graph = vec![vec![1], vec![2], vec![1, 3], vec![3, 4], vec![]];
        assert_eq!(on_cycle(&graph), vec![false, true, true, true, false]);
    }

    #[test]
    fn a_long_chain_is_no_cycle_and_does_not_recurse() {
        let n = 200_000;
        let graph: Vec<Vec<usize>> = (0..n).map(|i| if i + 1 < n { vec![i + 1] } else { vec![] }).collect();
        assert!(on_cycle(&graph).iter().all(|&c| !c));
    }
}
