#include "tachyoncoin/dag.hpp"

#include <algorithm>
#include <cstring>
#include <memory>
#include <queue>
#include <stdexcept>

namespace tachyoncoin {
namespace {

int cmp_hash(const Hash& a, const Hash& b) {
    if (a < b) return -1;
    if (b < a) return 1;
    return 0;
}

bool work_greater(const Hash& a, const Hash& b) { return a > b; }

DagBlockRef require_block(const DagView& view, const Hash& h) {
    auto b = view.block(h);
    if (!b) throw Error("DAG is missing a parent block");
    return *b;
}

GhostdagData require_gd(const DagView& view, const Hash& h) {
    auto g = view.ghostdag(h);
    if (!g) throw Error("DAG is missing GHOSTDAG metadata");
    return *g;
}

std::vector<Hash> parents_of(const DagView& view, const Hash& h) {
    auto b = require_block(view, h);
    if (!b.parents.empty()) return b.parents;
    return {};
}

}  // namespace

std::vector<uint8_t> GhostdagData::to_bytes() const {
    std::vector<uint8_t> out{'T', 'A', 'C', 'H', '.', 'g', 'd', 'a', 'g', '.', 'v', '1'};
    out.insert(out.end(), selected_parent.begin(), selected_parent.end());
    append_u64(out, blue_score);
    out.insert(out.end(), blue_work.begin(), blue_work.end());
    append_u32(out, static_cast<uint32_t>(mergeset_blues.size()));
    for (const auto& h : mergeset_blues) out.insert(out.end(), h.begin(), h.end());
    append_u32(out, static_cast<uint32_t>(mergeset_reds.size()));
    for (const auto& h : mergeset_reds) out.insert(out.end(), h.begin(), h.end());
    append_u32(out, static_cast<uint32_t>(parent_hashes.size()));
    for (const auto& h : parent_hashes) out.insert(out.end(), h.begin(), h.end());
    out.push_back(is_blue ? 1 : 0);
    return out;
}

GhostdagData GhostdagData::from_bytes(const std::vector<uint8_t>& bytes) {
    Reader r(bytes);
    r.expect("TACH.gdag.v1");
    GhostdagData g;
    g.selected_parent = r.arr32();
    g.blue_score = r.u64();
    g.blue_work = r.arr32();
    auto nb = r.u32();
    if (nb > kDagMaxMergeset + 1) throw Error("malformed ghostdag blues");
    for (uint32_t i = 0; i < nb; ++i) g.mergeset_blues.push_back(r.arr32());
    auto nr = r.u32();
    if (nr > kDagMaxMergeset) throw Error("malformed ghostdag reds");
    for (uint32_t i = 0; i < nr; ++i) g.mergeset_reds.push_back(r.arr32());
    auto np = r.u32();
    if (np > kMaxDagParents) throw Error("malformed ghostdag parents");
    for (uint32_t i = 0; i < np; ++i) g.parent_hashes.push_back(r.arr32());
    g.is_blue = r.u8() != 0;
    if (!r.done()) throw Error("malformed ghostdag trailing bytes");
    return g;
}

std::vector<Hash> normalize_parents(std::vector<Hash> parents) {
    parents.erase(std::remove(parents.begin(), parents.end(), Hash{}), parents.end());
    std::sort(parents.begin(), parents.end());
    parents.erase(std::unique(parents.begin(), parents.end()), parents.end());
    if (parents.size() > kMaxDagParents) throw Error("too many DAG parents");
    return parents;
}

Hash selected_parent_hash(const DagView& view, const std::vector<Hash>& parents) {
    if (parents.empty()) throw Error("DAG block has no parents");
    Hash best = parents.front();
    GhostdagData best_gd = require_gd(view, best);
    for (size_t i = 1; i < parents.size(); ++i) {
        GhostdagData gd = require_gd(view, parents[i]);
        if (work_greater(gd.blue_work, best_gd.blue_work) ||
            (gd.blue_work == best_gd.blue_work && cmp_hash(parents[i], best) < 0)) {
            best = parents[i];
            best_gd = gd;
        }
    }
    return best;
}

std::set<Hash> dag_past_walk(const DagView& view, const Hash& start, bool include_self) {
    std::set<Hash> out;
    std::vector<Hash> stack{start};
    std::set<Hash> seen{start};
    while (!stack.empty()) {
        Hash cur = stack.back();
        stack.pop_back();
        if (cur != start || include_self) out.insert(cur);
        for (const auto& p : parents_of(view, cur)) {
            if (p == Hash{} || !seen.insert(p).second) continue;
            stack.push_back(p);
        }
    }
    if (include_self) out.insert(start);
    return out;
}

std::set<Hash> dag_past(const DagView& view, const Hash& start, bool include_self) {
    if (view.inclusive_past) {
        if (auto cached = view.inclusive_past(start)) {
            if (include_self) return *cached;
            std::set<Hash> out = *cached;
            out.erase(start);
            return out;
        }
    }
    return dag_past_walk(view, start, include_self);
}

bool dag_is_ancestor(const DagView& view, const Hash& ancestor, const Hash& descendant) {
    if (ancestor == descendant) return true;
    auto past = dag_past(view, descendant, false);
    return past.count(ancestor) != 0;
}

bool dag_in_anticone(const DagView& view, const Hash& a, const Hash& b) {
    if (a == b) return false;
    return !dag_is_ancestor(view, a, b) && !dag_is_ancestor(view, b, a);
}

std::vector<Hash> mergeset_blocks_full(const DagView& view, const Hash& selected, const std::vector<Hash>& parents) {
    auto past_sp = dag_past_walk(view, selected, true);
    std::set<Hash> merge;
    for (const auto& p : parents) {
        if (p == selected) continue;
        merge.insert(p);
        auto past = dag_past_walk(view, p, false);
        merge.insert(past.begin(), past.end());
    }
    std::vector<Hash> out;
    for (const auto& h : merge) {
        if (!past_sp.count(h)) out.push_back(h);
    }
    return out;
}

namespace {

std::vector<Hash> mergeset_of(const DagView& view, const Hash& selected, const std::vector<Hash>& parents) {
    auto out = mergeset_blocks(view, selected, parents);
    if (out.size() > kDagMaxMergeset) throw Error("DAG mergeset exceeds the consensus bound");
    return out;
}

std::vector<Hash> order_mergeset(const DagView& view, std::vector<Hash> mergeset) {
    std::map<Hash, int> indeg;
    std::map<Hash, std::vector<Hash>> children;
    std::set<Hash> in_set(mergeset.begin(), mergeset.end());
    for (const auto& h : mergeset) indeg[h] = 0;
    for (const auto& h : mergeset) {
        for (const auto& p : parents_of(view, h)) {
            if (!in_set.count(p)) continue;
            children[p].push_back(h);
            indeg[h] += 1;
        }
    }
    auto better = [&](const Hash& a, const Hash& b) {
        auto ga = require_gd(view, a);
        auto gb = require_gd(view, b);
        if (ga.blue_work != gb.blue_work) return ga.blue_work > gb.blue_work;
        return a < b;
    };
    std::vector<Hash> ready;
    for (const auto& h : mergeset)
        if (indeg[h] == 0) ready.push_back(h);
    std::sort(ready.begin(), ready.end(), better);
    std::vector<Hash> ordered;
    while (!ready.empty()) {
        Hash h = ready.front();
        ready.erase(ready.begin());
        ordered.push_back(h);
        for (const auto& c : children[h]) {
            if (--indeg[c] == 0) {
                ready.push_back(c);
                std::sort(ready.begin(), ready.end(), better);
            }
        }
    }
    if (ordered.size() != mergeset.size()) {
        // Cycle or missing parent: fall back to the required (blue_work desc, hash asc) order.
        ordered = mergeset;
        std::sort(ordered.begin(), ordered.end(), better);
    }
    return ordered;
}

// ghostdag_run asks dag_in_anticone many times per block. Because blue_work is
// non-decreasing along every parent->child edge in a GHOSTDAG, a backwards
// search from descendant to ancestor can prune any branch whose blue_work drops
// below ancestor's blue_work, avoiding O(chain length) walks to genesis. Falls back
// to full dag_past if ghostdag metadata is absent or non-monotonic.
struct PastCache {
    const DagView& view;
    std::map<Hash, std::set<Hash>> past;
    std::map<Hash, std::optional<Hash>> work_cache;
    std::map<std::pair<Hash, Hash>, bool> anc_cache;
    explicit PastCache(const DagView& v) : view(v) {}
    const std::set<Hash>& of(const Hash& h) {
        auto it = past.find(h);
        if (it != past.end()) return it->second;
        return past.emplace(h, dag_past(view, h, false)).first->second;
    }
    std::optional<Hash> work_of(const Hash& h) {
        auto it = work_cache.find(h);
        if (it != work_cache.end()) return it->second;
        std::optional<Hash> w;
        if (auto gd = view.ghostdag(h)) w = gd->blue_work;
        return work_cache.emplace(h, w).first->second;
    }
    bool ancestor(const Hash& anc, const Hash& desc) {
        if (anc == desc) return true;
        auto key = std::make_pair(anc, desc);
        if (auto it = anc_cache.find(key); it != anc_cache.end()) return it->second;
        auto wa = work_of(anc);
        auto wd = work_of(desc);
        if (wa && wd) {
            if (*wd < *wa) return anc_cache[key] = false;
            std::queue<Hash> q;
            q.push(desc);
            std::set<Hash> visited{desc};
            bool ok = true;
            while (!q.empty()) {
                Hash cur = q.front();
                q.pop();
                auto wcur = work_of(cur);
                if (!wcur) {
                    ok = false;
                    break;
                }
                for (const auto& p : parents_of(view, cur)) {
                    if (p == anc) return anc_cache[key] = true;
                    if (!visited.insert(p).second) continue;
                    auto wp = work_of(p);
                    if (!wp || *wp > *wcur) {
                        ok = false;
                        break;
                    }
                    if (*wp < *wa) continue;
                    q.push(p);
                }
                if (!ok) break;
            }
            if (ok) return anc_cache[key] = false;
        }
        return anc_cache[key] = (of(desc).count(anc) != 0);
    }
    bool anticone(const Hash& a, const Hash& b) {
        if (a == b) return false;
        return !ancestor(a, b) && !ancestor(b, a);
    }
};

bool blue_candidate_ok_legacy(PastCache& cache, const Hash& candidate, const std::vector<Hash>& blues, uint32_t k) {
    uint32_t cand_anti = 0;
    for (const auto& b : blues) {
        if (cache.anticone(candidate, b)) ++cand_anti;
    }
    if (cand_anti > k) return false;
    for (const auto& b : blues) {
        if (!cache.anticone(candidate, b)) continue;
        uint32_t anti = 1;  // candidate itself
        for (const auto& o : blues) {
            if (o == b) continue;
            if (cache.anticone(b, o)) ++anti;
        }
        if (anti > k) return false;
    }
    return true;
}

bool blue_candidate_ok_full(PastCache& cache, const DagView& view, const Hash& selected_parent,
                            const Hash& candidate, const std::vector<Hash>& mergeset_blues, uint32_t k) {
    std::vector<Hash> blues = mergeset_blues;
    std::set<Hash> seen_blues(blues.begin(), blues.end());
    std::vector<Hash> cand_anticone;
    for (const auto& b : mergeset_blues) {
        if (cache.anticone(candidate, b)) cand_anticone.push_back(b);
    }
    if (cand_anticone.size() > k) return false;

    Hash cursor = selected_parent;
    std::set<Hash> visited_chain;
    while (cursor != Hash{} && visited_chain.insert(cursor).second) {
        bool covers_all = cache.ancestor(cursor, candidate);
        if (covers_all) {
            for (const auto& b : cand_anticone) {
                if (!cache.ancestor(cursor, b)) {
                    covers_all = false;
                    break;
                }
            }
        }
        if (covers_all) break;

        auto gd = view.ghostdag(cursor);
        if (!gd) break;
        for (const auto& mb : gd->mergeset_blues) {
            if (seen_blues.insert(mb).second) {
                blues.push_back(mb);
                if (cache.anticone(candidate, mb)) {
                    cand_anticone.push_back(mb);
                    if (cand_anticone.size() > k) return false;
                }
            }
        }
        if (gd->selected_parent == Hash{}) break;
        cursor = gd->selected_parent;
    }
    for (const auto& b : cand_anticone) {
        uint32_t anti = 1;  // candidate itself
        for (const auto& o : blues) {
            if (o == b) continue;
            if (cache.anticone(b, o)) {
                if (++anti > k) return false;
            }
        }
    }
    return true;
}

}  // namespace

std::vector<Hash> mergeset_blocks(const DagView& view, const Hash& selected, const std::vector<Hash>& parents) {
    bool extra = false;
    for (const auto& p : parents) {
        if (p != selected) {
            extra = true;
            break;
        }
    }
    // A single-parent block merges nothing.
    if (!extra) return {};

    // Exact dual-frontier search ordered by blue_work (non-increasing along every
    // child->parent edge). Expands past(selected) only down to the lowest blue_work
    // reached by the mergeset, making per-block cost O(|mergeset| log |mergeset|)
    // instead of O(chain length). Falls back to mergeset_blocks_full if ghostdag
    // metadata is missing or non-monotonic.
    auto gd_sel = view.ghostdag(selected);
    if (!gd_sel) return mergeset_blocks_full(view, selected, parents);

    struct FrontierItem {
        Hash work;
        Hash hash;
        bool operator<(const FrontierItem& o) const {
            if (work != o.work) return work < o.work;
            return hash < o.hash;
        }
    };
    std::priority_queue<FrontierItem> qs, qm;
    std::set<Hash> s_visited{selected};
    std::set<Hash> m_visited;
    qs.push(FrontierItem{gd_sel->blue_work, selected});

    for (const auto& p : parents) {
        if (p == selected) continue;
        auto gdp = view.ghostdag(p);
        if (!gdp) return mergeset_blocks_full(view, selected, parents);
        if (m_visited.insert(p).second) qm.push(FrontierItem{gdp->blue_work, p});
    }

    std::set<Hash> merge;
    while (!qm.empty()) {
        FrontierItem u = qm.top();
        qm.pop();
        while (!qs.empty() && qs.top().work >= u.work) {
            FrontierItem s = qs.top();
            qs.pop();
            for (const auto& ps : parents_of(view, s.hash)) {
                if (!s_visited.insert(ps).second) continue;
                auto gdps = view.ghostdag(ps);
                if (!gdps || gdps->blue_work > s.work) return mergeset_blocks_full(view, selected, parents);
                qs.push(FrontierItem{gdps->blue_work, ps});
            }
        }
        if (s_visited.count(u.hash)) continue;
        merge.insert(u.hash);
        for (const auto& pm : parents_of(view, u.hash)) {
            if (s_visited.count(pm)) continue;
            if (!m_visited.insert(pm).second) continue;
            auto gdpm = view.ghostdag(pm);
            if (!gdpm || gdpm->blue_work > u.work) return mergeset_blocks_full(view, selected, parents);
            qm.push(FrontierItem{gdpm->blue_work, pm});
        }
    }
    return std::vector<Hash>(merge.begin(), merge.end());
}

size_t dag_mergeset_size(const DagView& view, const std::vector<Hash>& parents) {
    if (parents.empty()) return 0;
    Hash selected = selected_parent_hash(view, parents);
    return mergeset_blocks(view, selected, parents).size();
}

GhostdagData ghostdag_run(const DagView& view, const std::vector<Hash>& parents_in, uint32_t k,
                          bool full_blue_k_cluster) {
    auto parents = parents_in;
    if (parents.empty()) throw Error("GHOSTDAG requires at least one parent");
    if (parents.size() > kMaxDagParents) throw Error("too many DAG parents");
    GhostdagData out;
    out.parent_hashes = parents;
    out.selected_parent = selected_parent_hash(view, parents);
    GhostdagData sp = require_gd(view, out.selected_parent);

    out.mergeset_blues.push_back(out.selected_parent);
    auto mergeset = order_mergeset(view, mergeset_of(view, out.selected_parent, parents));
    PastCache cache(view);
    for (const auto& cand : mergeset) {
        bool ok = full_blue_k_cluster
                      ? blue_candidate_ok_full(cache, view, out.selected_parent, cand, out.mergeset_blues, k)
                      : blue_candidate_ok_legacy(cache, cand, out.mergeset_blues, k);
        if (ok) out.mergeset_blues.push_back(cand);
        else out.mergeset_reds.push_back(cand);
    }
    out.blue_score = sp.blue_score + out.mergeset_blues.size();
    out.blue_work = sp.blue_work;
    for (const auto& b : out.mergeset_blues) {
        auto blk = require_block(view, b);
        out.blue_work = add_work(out.blue_work, block_work(blk.bits));
    }
    out.is_blue = true;
    return out;
}

std::vector<Hash> ghostdag_order(const DagView& view, const Hash& tip) {
    std::vector<Hash> chain;
    Hash cursor = tip;
    std::set<Hash> seen;
    while (cursor != Hash{} && seen.insert(cursor).second) {
        chain.push_back(cursor);
        auto gd = view.ghostdag(cursor);
        if (!gd || gd->selected_parent == Hash{}) break;
        cursor = gd->selected_parent;
    }
    std::reverse(chain.begin(), chain.end());
    std::vector<Hash> order;
    std::set<Hash> emitted;
    for (const auto& c : chain) {
        auto gd = view.ghostdag(c);
        if (gd) {
            for (const auto& b : gd->mergeset_blues) {
                if (b == gd->selected_parent) continue;
                if (emitted.insert(b).second) order.push_back(b);
            }
            for (const auto& r : gd->mergeset_reds) {
                if (emitted.insert(r).second) order.push_back(r);
            }
        }
        if (emitted.insert(c).second) order.push_back(c);
    }
    return order;
}

Hash dag_parents_commitment(const std::vector<Hash>& parents) {
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 'd', 'a', 'g', '.', 'p', 'a', 'r', 'e', 'n', 't', 's', '.', 'v', '1'};
    append_u32(buf, static_cast<uint32_t>(parents.size()));
    for (const auto& p : parents) buf.insert(buf.end(), p.begin(), p.end());
    return sha256(buf);
}

Hash dag_tx_root(const Block& b, const std::vector<Hash>& tx_hashes, bool* mutated) {
    Hash base = fork1_tx_root(b, tx_hashes, mutated);
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 'd', 'a', 'g', '.', 'b', 'i', 'n', 'd', '.', 'v', '1'};
    buf.insert(buf.end(), base.begin(), base.end());
    Hash pc = dag_parents_commitment(b.parent_hashes);
    buf.insert(buf.end(), pc.begin(), pc.end());
    return sha256(buf);
}

uint32_t scale_bits(uint32_t bits, uint64_t mul, uint64_t div, uint32_t pow_limit_bits) {
    if (div == 0) return bits;
    Hash target = compact_to_target(bits);
    // Multiply the 256-bit big-endian target by mul/div using 64-bit limbs.
    uint64_t limbs[4];
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        for (int b = 0; b < 8; ++b) v = (v << 8) | target[i * 8 + b];
        limbs[3 - i] = v;
    }
    // Wide multiply so a large regtest target times the LWMA numerator cannot overflow
    // and silently snap back to the previous bits.
    uint64_t wide[5]{};
    unsigned __int128 carry = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned __int128 prod = static_cast<unsigned __int128>(limbs[i]) * mul + carry;
        wide[i] = static_cast<uint64_t>(prod);
        carry = prod >> 64;
    }
    wide[4] = static_cast<uint64_t>(carry);
    unsigned __int128 rem = 0;
    uint64_t quot[5]{};
    for (int i = 4; i >= 0; --i) {
        unsigned __int128 cur = (rem << 64) | wide[i];
        quot[i] = static_cast<uint64_t>(cur / div);
        rem = cur % div;
    }
    if (quot[4] != 0) return pow_limit_bits;
    Hash be{};
    for (int i = 0; i < 4; ++i) {
        uint64_t v = quot[3 - i];
        for (int b = 7; b >= 0; --b) be[i * 8 + (7 - b)] = static_cast<uint8_t>(v >> (8 * b));
    }
    Hash limit = compact_to_target(pow_limit_bits);
    if (be > limit || be == Hash{}) be = limit;
    return target_to_compact(be);
}

uint32_t dag_next_bits(const DagView& view, const Hash& parent, uint32_t parent_bits, uint32_t pow_limit_bits,
                       uint64_t window, uint64_t target_ms) {
    if (parent == Hash{} || window < 2) return parent_bits;
    std::vector<DagBlockRef> chain;
    Hash cursor = parent;
    while (cursor != Hash{} && chain.size() < window + 1) {
        auto blk = view.block(cursor);
        if (!blk) break;
        chain.push_back(*blk);
        auto gd = view.ghostdag(cursor);
        if (!gd || gd->selected_parent == Hash{}) break;
        cursor = gd->selected_parent;
    }
    if (chain.size() < 2) return parent_bits;
    std::reverse(chain.begin(), chain.end());
    const size_t n = chain.size() - 1;
    unsigned __int128 weighted_time = 0;
    unsigned __int128 weight_sum = 0;
    unsigned __int128 target_acc = 0;
    for (size_t i = 1; i < chain.size(); ++i) {
        int64_t dt = static_cast<int64_t>(chain[i].timestamp_ms) - static_cast<int64_t>(chain[i - 1].timestamp_ms);
        if (dt < static_cast<int64_t>(kDagDaaMinStepMs)) dt = static_cast<int64_t>(kDagDaaMinStepMs);
        if (dt > static_cast<int64_t>(kDagDaaMaxStepMs)) dt = static_cast<int64_t>(kDagDaaMaxStepMs);
        uint64_t w = i;
        weighted_time += static_cast<unsigned __int128>(w) * static_cast<uint64_t>(dt);
        weight_sum += w;
        Hash t = compact_to_target(chain[i].bits);
        uint64_t hi = 0;
        for (int b = 0; b < 8; ++b) hi = (hi << 8) | t[b];
        // Use the high 64 bits of the target as a stable LWMA weight; compact
        // conversion after the multiply restores a consensus bits value.
        target_acc += hi == 0 ? 1 : hi;
    }
    if (weight_sum == 0 || n == 0) return parent_bits;
    unsigned __int128 expected = static_cast<unsigned __int128>(target_ms) * weight_sum;
    if (expected == 0) return parent_bits;
    // next = parent_target * weighted_time / expected, then clamp the step to 2x.
    uint32_t raw = scale_bits(parent_bits, static_cast<uint64_t>(std::min<unsigned __int128>(weighted_time, UINT64_MAX)),
                              static_cast<uint64_t>(std::min<unsigned __int128>(expected, UINT64_MAX)), pow_limit_bits);
    uint32_t easier_cap = scale_bits(parent_bits, 2, 1, pow_limit_bits);
    uint32_t harder_cap = scale_bits(parent_bits, 1, 2, pow_limit_bits);
    Hash raw_t = compact_to_target(raw);
    Hash easy_t = compact_to_target(easier_cap);
    Hash hard_t = compact_to_target(harder_cap);
    Hash limit = compact_to_target(pow_limit_bits);
    if (raw_t > easy_t) raw_t = easy_t;
    if (raw_t < hard_t) raw_t = hard_t;
    if (raw_t > limit || raw_t == Hash{}) raw_t = limit;
    (void)target_acc;
    return target_to_compact(raw_t);
}

uint64_t dag_mapped_height(uint64_t blue_score, uint64_t activation_height) {
    if (blue_score < activation_height) return blue_score;
    return activation_height + (blue_score - activation_height) / kDagEmissionScale;
}

uint64_t dag_blue_subsidy(const EmissionParams& emission, uint64_t blue_score, uint64_t activation_height,
                          uint64_t already_minted, bool is_blue) {
    if (!is_blue) return 0;
    uint64_t mapped = dag_mapped_height(blue_score, activation_height);
    uint64_t era_sub = emission.subsidy_at(mapped);
    uint64_t scaled = era_sub / kDagEmissionScale;
    uint64_t room = emission.max_supply > already_minted ? emission.max_supply - already_minted : 0;
    return scaled < room ? scaled : room;
}

}  // namespace tachyoncoin
