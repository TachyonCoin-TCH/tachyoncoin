#include "tachyoncoin/anchor.hpp"

#include <secp256k1.h>

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace tachyoncoin {
namespace {

const char* kAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

std::string base58_encode(const uint8_t* bytes, size_t n) {
    size_t zeros = 0;
    while (zeros < n && bytes[zeros] == 0) ++zeros;
    std::vector<uint8_t> b(bytes + zeros, bytes + n);
    std::vector<uint8_t> out;
    while (!b.empty()) {
        uint32_t rem = 0;
        std::vector<uint8_t> next;
        for (uint8_t byte : b) {
            uint32_t acc = (rem << 8) | byte;
            uint32_t q = acc / 58;
            rem = acc % 58;
            if (!next.empty() || q != 0) next.push_back(static_cast<uint8_t>(q));
        }
        out.push_back(static_cast<uint8_t>(kAlphabet[rem]));
        b = std::move(next);
    }
    std::string s(zeros, '1');
    s.append(out.rbegin(), out.rend());
    return s;
}

std::vector<uint8_t> base58_decode(std::string_view s) {
    size_t zeros = 0;
    while (zeros < s.size() && s[zeros] == '1') ++zeros;
    std::vector<uint8_t> acc;
    for (size_t i = zeros; i < s.size(); ++i) {
        const char* p = std::strchr(kAlphabet, s[i]);
        if (!p) throw Error("bad base58 string");
        uint32_t carry = static_cast<uint32_t>(p - kAlphabet);
        for (auto& byte : acc) {
            carry += static_cast<uint32_t>(byte) * 58;
            byte = static_cast<uint8_t>(carry & 0xff);
            carry >>= 8;
        }
        while (carry > 0) {
            acc.push_back(static_cast<uint8_t>(carry & 0xff));
            carry >>= 8;
        }
    }
    std::reverse(acc.begin(), acc.end());
    std::vector<uint8_t> out(zeros, 0);
    out.insert(out.end(), acc.begin(), acc.end());
    return out;
}

std::string base58check(const std::vector<uint8_t>& payload) {
    auto checksum = sha256d(payload.data(), payload.size());
    auto data = payload;
    data.insert(data.end(), checksum.begin(), checksum.begin() + 4);
    return base58_encode(data.data(), data.size());
}

std::vector<uint8_t> base58check_decode(std::string_view s) {
    auto data = base58_decode(s);
    if (data.size() < 5) throw Error("bad checksum");
    auto body = std::vector<uint8_t>(data.begin(), data.end() - 4);
    auto check = std::vector<uint8_t>(data.end() - 4, data.end());
    auto checksum = sha256d(body.data(), body.size());
    if (std::memcmp(check.data(), checksum.data(), 4) != 0) throw Error("bad checksum");
    return body;
}

secp256k1_context* ctx() {
    static secp256k1_context* c = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    return c;
}

std::string format_usd_micros(u128 micros) {
    u128 whole = micros / 1000000;
    u128 frac = micros % 1000000;
    std::ostringstream os;
    os << '$' << static_cast<unsigned long long>(whole) << '.' << std::setw(6) << std::setfill('0')
       << static_cast<unsigned long long>(frac);
    return os.str();
}

}  // namespace

std::string FeeQuote::format_usd() const { return format_usd_micros(total_usd_micros); }

uint64_t opreturn_output_vbytes(uint64_t payload_len) {
    uint64_t push = payload_len < 76 ? 1 : payload_len < 256 ? 2 : 3;
    return 8 + 1 + 1 + push + payload_len;
}
uint64_t estimate_anchor_vbytes(uint64_t payload_len) { return 11 + 68 + 31 + opreturn_output_vbytes(payload_len); }
uint64_t share_round_up(uint64_t cost, uint64_t batch) {
    if (batch == 0) return cost;
    return (cost + batch - 1) / batch;
}
u128 usd_micros(uint64_t sats, uint64_t price) { return static_cast<u128>(sats) * price / 100; }
FeeQuote quote_fee(const FeeSchedule& schedule, uint64_t price) {
    FeeQuote q;
    q.execution_fee = schedule.execution_fee;
    q.anchor_vbytes = schedule.anchor_vbytes;
    q.sat_per_vb = schedule.sat_per_vb;
    q.anchor_cost_sats = schedule.anchor_vbytes * schedule.sat_per_vb;
    q.spread_txs = schedule.spread_txs;
    q.anchor_share = share_round_up(q.anchor_cost_sats, schedule.spread_txs);
    q.total_sats = schedule.execution_fee + q.anchor_share;
    q.total_usd_micros = usd_micros(q.total_sats, price);
    q.btc_price_usd = price;
    return q;
}
std::optional<uint64_t> minimum_spread_for_subcent(uint64_t cost, uint64_t execution_fee, uint64_t price) {
    uint64_t cap = 0;
    while (usd_micros(cap + 1, price) < kOneCentUsdMicros) {
        ++cap;
        if (cap > 10'000'000) break;
    }
    if (execution_fee > cap) return std::nullopt;
    uint64_t share_cap = cap - execution_fee;
    if (cost == 0) return 1;
    if (share_cap == 0) return std::nullopt;
    return std::max<uint64_t>(1, share_round_up(cost, share_cap));
}
std::vector<FeeQuote> example_matrix(uint64_t spread) {
    uint64_t rates[] = {5, 10, 20, 50};
    uint64_t prices[] = {40000, 60000, 100000, 150000, 200000};
    std::vector<FeeQuote> rows;
    for (auto rate : rates) {
        for (auto price : prices) {
            FeeSchedule s;
            s.sat_per_vb = rate;
            s.spread_txs = spread;
            s.anchor_vbytes = estimate_anchor_vbytes(80);
            rows.push_back(quote_fee(s, price));
        }
    }
    return rows;
}

std::array<uint8_t, 33> pubkey_from_secret(const std::array<uint8_t, 32>& secret) {
    if (!secp256k1_ec_seckey_verify(ctx(), secret.data())) throw Error("secret key is not valid secp256k1");
    secp256k1_pubkey pk;
    if (!secp256k1_ec_pubkey_create(ctx(), &pk, secret.data())) throw Error("secret key is not valid secp256k1");
    std::array<uint8_t, 33> out{};
    size_t len = out.size();
    secp256k1_ec_pubkey_serialize(ctx(), out.data(), &len, &pk, SECP256K1_EC_COMPRESSED);
    return out;
}
std::string wif_encode(const std::array<uint8_t, 32>& secret, uint8_t version) {
    std::vector<uint8_t> payload;
    payload.push_back(version);
    payload.insert(payload.end(), secret.begin(), secret.end());
    payload.push_back(0x01);
    return base58check(payload);
}
std::array<uint8_t, 32> wif_decode(std::string_view wif) {
    auto data = base58check_decode(wif);
    if (data.size() != 34 || data[33] != 0x01 || data[0] != kRegtestWifVersion) throw Error("unexpected key version");
    std::array<uint8_t, 32> secret{};
    std::memcpy(secret.data(), data.data() + 1, 32);
    return secret;
}
std::vector<uint8_t> multisig_redeem_script(uint8_t threshold, std::vector<std::array<uint8_t, 33>> pubkeys) {
    if (pubkeys.empty() || pubkeys.size() > 15) throw Error("need at least one key");
    if (threshold == 0 || threshold > pubkeys.size()) throw Error("threshold is zero or larger than the key set");
    std::sort(pubkeys.begin(), pubkeys.end());
    std::vector<uint8_t> script;
    script.push_back(static_cast<uint8_t>(0x50 + threshold));
    for (const auto& pk : pubkeys) {
        script.push_back(33);
        script.insert(script.end(), pk.begin(), pk.end());
    }
    script.push_back(static_cast<uint8_t>(0x50 + pubkeys.size()));
    script.push_back(0xae);
    return script;
}
std::array<uint8_t, 20> hash160(const uint8_t* data, size_t n) {
    auto sha = sha256(data, n);
    std::array<uint8_t, 20> out{};
    ripemd160(sha.data(), sha.size(), out.data());
    return out;
}
std::vector<uint8_t> p2sh_script_pubkey(const std::vector<uint8_t>& redeem) {
    auto h = hash160(redeem.data(), redeem.size());
    std::vector<uint8_t> v{0xa9, 0x14};
    v.insert(v.end(), h.begin(), h.end());
    v.push_back(0x87);
    return v;
}
std::string p2sh_address(const std::vector<uint8_t>& redeem, uint8_t version) {
    auto h = hash160(redeem.data(), redeem.size());
    std::vector<uint8_t> payload{version};
    payload.insert(payload.end(), h.begin(), h.end());
    return base58check(payload);
}

std::array<uint8_t, 80> AnchorCommitment::encode() const {
    std::array<uint8_t, 80> out{};
    out[0] = 'T';
    out[1] = 'A';
    out[2] = 'C';
    out[3] = 'H';
    out[4] = 0x01;
    out[5] = 0x01;
    for (int i = 0; i < 8; ++i) out[8 + i] = static_cast<uint8_t>(batch_number >> (8 * i));
    std::memcpy(out.data() + 16, state_root.data(), 32);
    std::memcpy(out.data() + 48, batch_hash.data(), 32);
    return out;
}
AnchorCommitment AnchorCommitment::decode(const uint8_t* data, size_t n) {
    if (n != 80) throw Error("OP_RETURN payload must be exactly 80 bytes");
    if (std::memcmp(data, "TACH", 4) != 0) throw Error("magic is not TACH");
    if (data[4] != 0x01) throw Error("unsupported version");
    if (data[5] != 0x01) throw Error("product tag is not TachyonCoin");
    if (data[6] != 0 || data[7] != 0) throw Error("reserved bytes are not zero");
    AnchorCommitment c;
    for (int i = 0; i < 8; ++i) c.batch_number |= static_cast<uint64_t>(data[8 + i]) << (8 * i);
    std::memcpy(c.state_root.data(), data + 16, 32);
    std::memcpy(c.batch_hash.data(), data + 48, 32);
    return c;
}
std::array<uint8_t, 40> DepositMarker::encode() const {
    std::array<uint8_t, 40> out{};
    out[0] = 'T';
    out[1] = 'A';
    out[2] = 'C';
    out[3] = 'H';
    out[4] = 0x02;
    out[5] = 0x01;
    std::memcpy(out.data() + 8, recipient.data(), 32);
    return out;
}
DepositMarker DepositMarker::decode(const uint8_t* data, size_t n) {
    if (n != 40 || std::memcmp(data, "TACH", 4) != 0 || data[4] != 0x02 || data[5] != 0x01 || data[6] || data[7]) {
        throw Error("deposit payload is malformed");
    }
    DepositMarker m;
    std::memcpy(m.recipient.data(), data + 8, 32);
    return m;
}
std::optional<std::vector<uint8_t>> opreturn_payload(const uint8_t* script, size_t n) {
    if (n < 2 || script[0] != 0x6a) return std::nullopt;
    size_t len = 0;
    const uint8_t* rest = nullptr;
    if (script[1] < 0x4c) {
        len = script[1];
        rest = script + 2;
    } else if (script[1] == 0x4c && n >= 3) {
        len = script[2];
        rest = script + 3;
    } else if (script[1] == 0x4d && n >= 4) {
        len = script[2] | (script[3] << 8);
        rest = script + 4;
    } else {
        return std::nullopt;
    }
    if (static_cast<size_t>(script + n - rest) < len) return std::nullopt;
    return std::vector<uint8_t>(rest, rest + len);
}
std::optional<std::vector<uint8_t>> opreturn_payload_hex(std::string_view hex) {
    try {
        auto script = hex_decode(hex);
        return opreturn_payload(script.data(), script.size());
    } catch (...) {
        return std::nullopt;
    }
}
FinalityStep classify_confirmations(int64_t confs, uint64_t required) {
    FinalityStep s;
    if (confs < 0) {
        s.kind = FinalityStepKind::Conflicted;
    } else if (confs == 0) {
        s.kind = FinalityStepKind::InMempool;
    } else if (static_cast<uint64_t>(confs) < std::max<uint64_t>(required, 1)) {
        s.kind = FinalityStepKind::Anchored;
        s.confs = static_cast<uint64_t>(confs);
    } else {
        s.kind = FinalityStepKind::Finalized;
        s.confs = static_cast<uint64_t>(confs);
    }
    return s;
}
void BridgeBook::observe_credited(const std::vector<Hash>& credited, const std::vector<Hash>& still) {
    for (const auto& id : credited) {
        if (std::find(still.begin(), still.end(), id) == still.end()) {
            paused = true;
            pause_reason = "credited deposit " + hex_encode(id) + " is no longer on the settlement chain";
            return;
        }
    }
}

}  // namespace tachyoncoin
