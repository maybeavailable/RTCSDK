#include "moq/http3_webtransport.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <mutex>
#include <set>
#include <utility>

#include "modules/rtp_rtcp/byte_io.h"
#include "moq/moq_transport.h"

namespace rtc {
// --- ast_helpers_begin ---
namespace {
using U8View = ArrayView<const uint8_t>;
using U8Vec = std::vector<uint8_t>;
template <typename C, typename K> inline void EraseIf(bool c, C& m, const K& k) {
  if (c) {
    m.erase(k);
  }
}
template <typename C, typename V = typename C::value_type>
inline void PushIf(bool c, C& v, V&& x) {
  if (c) {
    v.push_back(std::forward<V>(x));
  }
}
template <typename Q> inline void QuicCloseIf(const Q& q, uint64_t e) {
  if (q) {
    q->Close(e);
  }
}
template <typename Q> inline void QuicResetIf(const Q& q, uint64_t s, uint64_t e) {
  if (q) {
    q->ResetStream(s, e);
  }
}
template <typename Q> inline void QuicStopIf(const Q& q, uint64_t s, uint64_t e) {
  if (q) {
    q->StopSending(s, e);
  }
}
template <typename Q> inline void QuicWriteIf(const Q& q, uint64_t s, U8View d, bool f) {
  if (q) {
    q->WriteStream(s, d, f);
  }
}
constexpr auto kMoRlx = std::memory_order_relaxed, kMoAcq = std::memory_order_acquire,
               kMoRel = std::memory_order_release, kMoAr = std::memory_order_acq_rel;
}  // namespace
// --- ast_helpers_end ---
namespace {

constexpr uint64_t kH3StreamControl = 0x00, kH3StreamPush = 0x01;
constexpr uint64_t kH3StreamWtUni = 0x54, kWtSignalBidi = 0x41, kH3FramePushPromise = 0x05;
constexpr uint64_t kSetQpackCap = 0x01, kSetMaxFieldSz = 0x06, kSetQpackBlocked = 0x07;
constexpr uint64_t kSetConnectProto = 0x08, kSetH3Dgram = 0x33, kSetH3Dgram00 = 0xFFD277ULL;
constexpr uint64_t kSetWtLegacy = 0x2B603742ULL, kSetWtMaxSess07 = 0xC671706AULL;
constexpr uint64_t kSetWtMaxSess = 0x14E9CD29ULL, kSetWtInitMaxData = 0x2B61ULL;
constexpr uint64_t kSetWtInitMaxUni = 0x2B64ULL, kSetWtInitMaxBidi = 0x2B65ULL;
constexpr uint64_t kH3NoError = 0x0100, kH3GeneralProtoErr = 0x0101, kH3StreamCreateErr = 0x0103;
constexpr uint64_t kH3ClosedCrit = 0x0104, kH3FrameUnexp = 0x0105, kH3ExcessLoad = 0x0107;
constexpr uint64_t kH3IdErr = 0x0108, kH3SettingsErr = 0x0109, kH3MissingSettings = 0x010A;
constexpr uint64_t kH3ReqRejected = 0x010B, kH3MsgErr = 0x010E;
constexpr uint64_t kWtSessGone = 0x170D7B68ULL, kWtBufRejected = 0x3994BD84ULL;
constexpr size_t kMaxCtrlBuf = 64 << 10, kMaxHdrBytes = 65536, kMaxBodyBytes = 4 << 20;
constexpr size_t kMaxCapBuf = 64 << 10, kMaxEarlyBuf = 256 << 10, kMaxStreams = 2048;
std::string ToLowerAscii(std::string_view s) {
  std::string out(s.size(), '\0');
  for (size_t i = 0; i < s.size(); ++i) {
    out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
  }
  return out;
}
uint64_t AllocWtVirtualSid() noexcept {
  static std::atomic<uint64_t> ctr{1};
  const uint64_t r = ctr.fetch_add(1, kMoRlx) & (kWtVirtualSessionBit - 1);
  return kWtVirtualSessionBit | (r != 0 ? r : 1);
}
std::string FormatWtProto(std::string_view proto) {
  std::string out = "\"";
  for (char c : proto) {
    PushIf(c == '"' || c == '\\', out, '\\');
    out.push_back(c);
  }
  out.push_back('"');
  return out;
}
U8Vec EncodeH3Dgram(uint64_t csid, U8View payload) {
  U8Vec out;
  out.reserve(8 + payload.size());
  QuicVarInt::Append(csid >> 2, &out);
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}
bool DecodeH3Dgram(U8View wire, uint64_t* csid, U8View* pay) {
  size_t off = 0;
  uint64_t qid = 0;
  if (!QuicVarInt::Read(wire, &off, &qid) || qid >= (uint64_t{1} << 60)) {
    return false;
  }
  *csid = qid << 2;
  *pay = wire.subview(off);
  return true;
}
uint64_t ToWtErr(uint64_t h3_code) {
  return Http3CodeToWebTransportCode(h3_code).value_or(h3_code);
}
struct HuffSym {
  uint32_t code;
  uint8_t bit_len;
};
struct StaticHdr {
  const char* name;
  const char* value;
};
constexpr HuffSym kRfc7541Huffman[257] = {
    {0x1ff8u, 13}, {0x7fffd8u, 23}, {0xfffffe2u, 28}, {0xfffffe3u, 28}, {0xfffffe4u, 28},
    {0xfffffe5u, 28}, {0xfffffe6u, 28}, {0xfffffe7u, 28}, {0xfffffe8u, 28}, {0xffffeau, 24},
    {0x3ffffffcu, 30}, {0xfffffe9u, 28}, {0xfffffeau, 28}, {0x3ffffffdu, 30}, {0xfffffebu, 28},
    {0xfffffecu, 28}, {0xfffffedu, 28}, {0xfffffeeu, 28}, {0xfffffefu, 28}, {0xffffff0u, 28},
    {0xffffff1u, 28}, {0xffffff2u, 28}, {0x3ffffffeu, 30}, {0xffffff3u, 28}, {0xffffff4u, 28},
    {0xffffff5u, 28}, {0xffffff6u, 28}, {0xffffff7u, 28}, {0xffffff8u, 28}, {0xffffff9u, 28},
    {0xffffffau, 28}, {0xffffffbu, 28}, {0x14u, 6}, {0x3f8u, 10}, {0x3f9u, 10}, {0xffau, 12},
    {0x1ff9u, 13}, {0x15u, 6}, {0xf8u, 8}, {0x7fau, 11}, {0x3fau, 10}, {0x3fbu, 10}, {0xf9u, 8},
    {0x7fbu, 11}, {0xfau, 8}, {0x16u, 6}, {0x17u, 6}, {0x18u, 6}, {0x0u, 5}, {0x1u, 5}, {0x2u, 5},
    {0x19u, 6}, {0x1au, 6}, {0x1bu, 6}, {0x1cu, 6}, {0x1du, 6}, {0x1eu, 6}, {0x1fu, 6},
    {0x5cu, 7}, {0xfbu, 8}, {0x7ffcu, 15}, {0x20u, 6}, {0xffbu, 12}, {0x3fcu, 10}, {0x1ffau, 13},
    {0x21u, 6}, {0x5du, 7}, {0x5eu, 7}, {0x5fu, 7}, {0x60u, 7}, {0x61u, 7}, {0x62u, 7},
    {0x63u, 7}, {0x64u, 7}, {0x65u, 7}, {0x66u, 7}, {0x67u, 7}, {0x68u, 7}, {0x69u, 7},
    {0x6au, 7}, {0x6bu, 7}, {0x6cu, 7}, {0x6du, 7}, {0x6eu, 7}, {0x6fu, 7}, {0x70u, 7},
    {0x71u, 7}, {0x72u, 7}, {0xfcu, 8}, {0x73u, 7}, {0xfdu, 8}, {0x1ffbu, 13}, {0x7fff0u, 19},
    {0x1ffcu, 13}, {0x3ffcu, 14}, {0x22u, 6}, {0x7ffdu, 15}, {0x3u, 5}, {0x23u, 6}, {0x4u, 5},
    {0x24u, 6}, {0x5u, 5}, {0x25u, 6}, {0x26u, 6}, {0x27u, 6}, {0x6u, 5}, {0x74u, 7}, {0x75u, 7},
    {0x28u, 6}, {0x29u, 6}, {0x2au, 6}, {0x7u, 5}, {0x2bu, 6}, {0x76u, 7}, {0x2cu, 6}, {0x8u, 5},
    {0x9u, 5}, {0x2du, 6}, {0x77u, 7}, {0x78u, 7}, {0x79u, 7}, {0x7au, 7}, {0x7bu, 7},
    {0x7ffeu, 15}, {0x7fcu, 11}, {0x3ffdu, 14}, {0x1ffdu, 13}, {0xffffffcu, 28}, {0xfffe6u, 20},
    {0x3fffd2u, 22}, {0xfffe7u, 20}, {0xfffe8u, 20}, {0x3fffd3u, 22}, {0x3fffd4u, 22},
    {0x3fffd5u, 22}, {0x7fffd9u, 23}, {0x3fffd6u, 22}, {0x7fffdau, 23}, {0x7fffdbu, 23},
    {0x7fffdcu, 23}, {0x7fffddu, 23}, {0x7fffdeu, 23}, {0xffffebu, 24}, {0x7fffdfu, 23},
    {0xffffecu, 24}, {0xffffedu, 24}, {0x3fffd7u, 22}, {0x7fffe0u, 23}, {0xffffeeu, 24},
    {0x7fffe1u, 23}, {0x7fffe2u, 23}, {0x7fffe3u, 23}, {0x7fffe4u, 23}, {0x1fffdcu, 21},
    {0x3fffd8u, 22}, {0x7fffe5u, 23}, {0x3fffd9u, 22}, {0x7fffe6u, 23}, {0x7fffe7u, 23},
    {0xffffefu, 24}, {0x3fffdau, 22}, {0x1fffddu, 21}, {0xfffe9u, 20}, {0x3fffdbu, 22},
    {0x3fffdcu, 22}, {0x7fffe8u, 23}, {0x7fffe9u, 23}, {0x1fffdeu, 21}, {0x7fffeau, 23},
    {0x3fffddu, 22}, {0x3fffdeu, 22}, {0xfffff0u, 24}, {0x1fffdfu, 21}, {0x3fffdfu, 22},
    {0x7fffebu, 23}, {0x7fffecu, 23}, {0x1fffe0u, 21}, {0x1fffe1u, 21}, {0x3fffe0u, 22},
    {0x1fffe2u, 21}, {0x7fffedu, 23}, {0x3fffe1u, 22}, {0x7fffeeu, 23}, {0x7fffefu, 23},
    {0xfffeau, 20}, {0x3fffe2u, 22}, {0x3fffe3u, 22}, {0x3fffe4u, 22}, {0x7ffff0u, 23},
    {0x3fffe5u, 22}, {0x3fffe6u, 22}, {0x7ffff1u, 23}, {0x3ffffe0u, 26}, {0x3ffffe1u, 26},
    {0xfffebu, 20}, {0x7fff1u, 19}, {0x3fffe7u, 22}, {0x7ffff2u, 23}, {0x3fffe8u, 22},
    {0x1ffffecu, 25}, {0x3ffffe2u, 26}, {0x3ffffe3u, 26}, {0x3ffffe4u, 26}, {0x7ffffdeu, 27},
    {0x7ffffdfu, 27}, {0x3ffffe5u, 26}, {0xfffff1u, 24}, {0x1ffffedu, 25}, {0x7fff2u, 19},
    {0x1fffe3u, 21}, {0x3ffffe6u, 26}, {0x7ffffe0u, 27}, {0x7ffffe1u, 27}, {0x3ffffe7u, 26},
    {0x7ffffe2u, 27}, {0xfffff2u, 24}, {0x1fffe4u, 21}, {0x1fffe5u, 21}, {0x3ffffe8u, 26},
    {0x3ffffe9u, 26}, {0xffffffdu, 28}, {0x7ffffe3u, 27}, {0x7ffffe4u, 27}, {0x7ffffe5u, 27},
    {0xfffecu, 20}, {0xfffff3u, 24}, {0xfffedu, 20}, {0x1fffe6u, 21}, {0x3fffe9u, 22},
    {0x1fffe7u, 21}, {0x1fffe8u, 21}, {0x7ffff3u, 23}, {0x3fffeau, 22}, {0x3fffebu, 22},
    {0x1ffffeeu, 25}, {0x1ffffefu, 25}, {0xfffff4u, 24}, {0xfffff5u, 24}, {0x3ffffeau, 26},
    {0x7ffff4u, 23}, {0x3ffffebu, 26}, {0x7ffffe6u, 27}, {0x3ffffecu, 26}, {0x3ffffedu, 26},
    {0x7ffffe7u, 27}, {0x7ffffe8u, 27}, {0x7ffffe9u, 27}, {0x7ffffeau, 27}, {0x7ffffebu, 27},
    {0xffffffeu, 28}, {0x7ffffecu, 27}, {0x7ffffedu, 27}, {0x7ffffeeu, 27}, {0x7ffffefu, 27},
    {0x7fffff0u, 27}, {0x3ffffeeu, 26}, {0x3fffffffu, 30}
};
constexpr StaticHdr kQpackStaticTable[99] = {
    {":authority", ""}, {":path", "/"}, {"age", "0"}, {"content-disposition", ""},
    {"content-length", "0"}, {"cookie", ""}, {"date", ""}, {"etag", ""},
    {"if-modified-since", ""}, {"if-none-match", ""}, {"last-modified", ""}, {"link", ""},
    {"location", ""}, {"referer", ""}, {"set-cookie", ""}, {":method", "CONNECT"},
    {":method", "DELETE"}, {":method", "GET"}, {":method", "HEAD"}, {":method", "OPTIONS"},
    {":method", "POST"}, {":method", "PUT"}, {":scheme", "http"}, {":scheme", "https"},
    {":status", "103"}, {":status", "200"}, {":status", "304"}, {":status", "404"},
    {":status", "503"}, {"accept", "*/*"}, {"accept", "application/dns-message"},
    {"accept-encoding", "gzip, deflate, br"}, {"accept-ranges", "bytes"},
    {"access-control-allow-headers", "cache-control"},
    {"access-control-allow-headers", "content-type"}, {"access-control-allow-origin", "*"},
    {"cache-control", "max-age=0"}, {"cache-control", "max-age=2592000"},
    {"cache-control", "max-age=604800"}, {"cache-control", "no-cache"},
    {"cache-control", "no-store"}, {"cache-control", "public, max-age=31536000"},
    {"content-encoding", "br"}, {"content-encoding", "gzip"},
    {"content-type", "application/dns-message"}, {"content-type", "application/javascript"},
    {"content-type", "application/json"}, {"content-type", "application/x-www-form-urlencoded"},
    {"content-type", "image/gif"}, {"content-type", "image/jpeg"}, {"content-type", "image/png"},
    {"content-type", "text/css"}, {"content-type", "text/html;charset=utf-8"},
    {"content-type", "text/plain"}, {"content-type", "text/plain;charset=utf-8"},
    {"range", "bytes=0-"}, {"strict-transport-security", "max-age=31536000"},
    {"strict-transport-security", "max-age=31536000;includesubdomains"},
    {"strict-transport-security", "max-age=31536000;includesubdomains;preload"},
    {"vary", "accept-encoding"}, {"vary", "origin"}, {"x-content-type-options", "nosniff"},
    {"x-xss-protection", "1; mode=block"}, {":status", "100"}, {":status", "204"},
    {":status", "206"}, {":status", "302"}, {":status", "400"}, {":status", "403"},
    {":status", "421"}, {":status", "425"}, {":status", "500"}, {"accept-language", ""},
    {"access-control-allow-credentials", "FALSE"}, {"access-control-allow-credentials", "TRUE"},
    {"access-control-allow-headers", "*"}, {"access-control-allow-methods", "get"},
    {"access-control-allow-methods", "get, post, options"},
    {"access-control-allow-methods", "options"},
    {"access-control-expose-headers", "content-length"},
    {"access-control-request-headers", "content-type"}, {"access-control-request-method", "get"},
    {"access-control-request-method", "post"}, {"alt-svc", "clear"}, {"authorization", ""},
    {"content-security-policy", "script-src 'none';object-src 'none';base-uri 'none'"},
    {"early-data", "1"}, {"expect-ct", ""}, {"forwarded", ""}, {"if-range", ""}, {"origin", ""},
    {"purpose", "prefetch"}, {"server", ""}, {"timing-allow-origin", "*"},
    {"upgrade-insecure-requests", "1"}, {"user-agent", ""}, {"x-forwarded-for", ""},
    {"x-frame-options", "deny"}, {"x-frame-options", "sameorigin"}
};
struct HuffStep {
  uint16_t next = 0;
  uint8_t cnt = 0, s0 = 0, s1 = 0;
};
struct HuffFastTbl {
  std::vector<std::array<HuffStep, 256>> steps;
  U8Vec eos;
};
const HuffFastTbl& GetHuffTbl() {
  static const HuffFastTbl tbl = []() {
    struct Node {
      int16_t ch[2]{-1, -1}, sym = -1;
    };
    std::vector<Node> trie(1);
    trie.reserve(514);
    for (int sym = 0; sym < 257; ++sym) {
      int cur = 0;
      for (int b = int(kRfc7541Huffman[sym].bit_len) - 1; b >= 0; --b) {
        const int bit = int((kRfc7541Huffman[sym].code >> b) & 1u);
        if (trie[size_t(cur)].ch[bit] < 0) {
          trie[size_t(cur)].ch[bit] = int16_t(trie.size());
          trie.emplace_back();
        }
        cur = trie[size_t(cur)].ch[bit];
      }
      trie[size_t(cur)].sym = int16_t(sym);
    }
    std::vector<int> t2i(trie.size(), -1), i2t;
    for (size_t i = 0; i < trie.size(); ++i) {
      if (trie[i].sym < 0) {
        t2i[i] = int(i2t.size());
        i2t.push_back(int(i));
      }
    }
    HuffFastTbl out{std::vector<std::array<HuffStep, 256>>(i2t.size()), U8Vec(i2t.size(), 0)};
    for (int k = 0, pad = 0; k <= 7 && pad >= 0 && trie[size_t(pad)].sym < 0; ++k) {
      out.eos[size_t(t2i[size_t(pad)])] = 1;
      pad = trie[size_t(pad)].ch[1];
    }
    for (size_t s = 0; s < i2t.size(); ++s) {
      for (int byte = 0; byte < 256; ++byte) {
        int cur = i2t[s];
        HuffStep st;
        for (int b = 7; b >= 0; --b) {
          cur = trie[size_t(cur)].ch[(byte >> b) & 1];
          if (cur < 0 || trie[size_t(cur)].sym == 256) {
            st.cnt = 0xFFu;
            break;
          }
          if (trie[size_t(cur)].sym >= 0) {
            (st.cnt++ == 0 ? st.s0 : st.s1) = uint8_t(trie[size_t(cur)].sym);
            cur = 0;
          }
        }
        st.next = st.cnt != 0xFFu ? uint16_t(t2i[size_t(cur)]) : 0;
        out.steps[s][size_t(byte)] = st;
      }
    }
    return out;
  }();
  return tbl;
}
void PutPrefInt(uint64_t val, uint8_t pbits, uint8_t hmask, U8Vec* out) {
  const uint64_t mp = (uint64_t{1} << pbits) - 1;
  if (val < mp) {
    out->push_back(uint8_t(hmask | val));
    return;
  }
  out->push_back(uint8_t(hmask | mp));
  for (val -= mp; val >= 128; val >>= 7) {
    out->push_back(uint8_t((val & 0x7Fu) | 0x80u));
  }
  out->push_back(uint8_t(val));
}
bool GetPrefInt(U8View d, size_t* off, uint8_t pbits, uint64_t* out) {
  if (*off >= d.size()) {
    return false;
  }
  const uint64_t mp = (uint64_t{1} << pbits) - 1;
  uint64_t val = d[(*off)++] & mp;
  if (val < mp) {
    *out = val;
    return true;
  }
  for (uint32_t sh = 0; *off < d.size() && sh <= 56; sh += 7) {
    const uint8_t b = d[(*off)++];
    val += uint64_t(b & 0x7Fu) << sh;
    if ((b & 0x80u) == 0) {
      *out = val;
      return true;
    }
  }
  return false;
}
void PutQpackStr(std::string_view s, uint8_t pb, uint8_t hm, uint8_t hfm, bool huff, U8Vec* out) {
  if (huff && !s.empty()) {
    const auto h = QpackCodec::HuffmanEncode(s);
    if (h.size() < s.size()) {
      PutPrefInt(h.size(), pb, uint8_t(hm | hfm), out);
      out->insert(out->end(), h.begin(), h.end());
      return;
    }
  }
  PutPrefInt(s.size(), pb, hm, out);
  out->insert(out->end(), s.begin(), s.end());
}
bool GetQpackStr(U8View d, size_t* off, uint8_t pb, uint8_t hfm, std::string* s) {
  if (*off >= d.size()) {
    return false;
  }
  const bool is_huff = (d[*off] & hfm) != 0;
  uint64_t len = 0;
  if (!GetPrefInt(d, off, pb, &len) || len > d.size() - *off) {
    return false;
  }
  const auto sl = d.subview(*off, size_t(len));
  *off += size_t(len);
  return is_huff ? QpackCodec::HuffmanDecode(sl, s)
                 : (s->assign(reinterpret_cast<const char*>(sl.data()), sl.size()), true);
}
U8Vec CloseSessFrm(uint64_t code) {
  U8Vec f;
  Http3Frame::Append(kH3FrameData, WebTransportCapsule::EncodeCloseSession(uint32_t(code), ""), &f);
  return f;
}
U8Vec EncodeH3Msg(const std::vector<HttpHeaderField>& hdrs, U8View body = {}) {
  U8Vec wire;
  Http3Frame::Append(kH3FrameHeaders, QpackCodec::EncodeFieldSection(hdrs, true), &wire);
  if (!body.empty()) {
    Http3Frame::Append(kH3FrameData, body, &wire);
  }
  return wire;
}
template <typename Q> void WtStopReset(const Q& q, uint64_t sid, uint64_t err, bool is_uni) {
  QuicStopIf(q, sid, err);
  if (!is_uni) {
    QuicResetIf(q, sid, err);
  }
}
template <typename Q> int WtSendDg(const Q& q, bool active, bool dg_ok, uint64_t csid, U8View d) {
  return (!q || !active) ? RTC_ERR_NOT_CONNECTED : dg_ok ? q->SendDatagram(EncodeH3Dgram(csid, d))
      : RTC_ERR_PROTOCOL;
}
template <typename Q> size_t WtMaxDg(const Q& q, bool dg_ok) {
  const size_t b = (q && dg_ok) ? q->max_datagram_size() : 0;
  return b > 8 ? (b - 8) : 0;
}
bool ParseH3Hdrs(U8View p, Http3Request* req, Http3Response* resp,
                 bool* saw_wt = nullptr, std::vector<std::string>* wt_p = nullptr) {
  std::vector<HttpHeaderField> dec;
  if (p.size() > kMaxHdrBytes || !QpackCodec::DecodeFieldSection(p, &dec, kMaxHdrBytes)) {
    return false;
  }
  for (auto& h : dec) {
    if (resp) {
      if (h.name == ":status") {
        resp->status = std::atoi(h.value.c_str());
      } else {
        if (saw_wt && h.name == "wt-protocol") {
          *saw_wt = true;
          *wt_p = ParseWtAvailableProtocols(h.value);
        }
        resp->headers.push_back(std::move(h));
      }
    } else if (req) {
      std::string* pf = h.name == ":method" ? &req->method : h.name == ":scheme" ? &req->scheme :
          h.name == ":authority" ? &req->authority : h.name == ":path" ? &req->path : h.name ==
          ":protocol" ? &req->protocol : nullptr;
      if (pf) {
        *pf = std::move(h.value);
      } else {
        if (saw_wt && h.name == "wt-available-protocols") {
          *saw_wt = true;
          *wt_p = ParseWtAvailableProtocols(h.value);
        }
        req->headers.push_back(std::move(h));
      }
    }
  }
  return true;
}
template <typename Fn> bool DrainH3Frames(moq_detail::MoqReadBuffer* buf, Fn&& on_frame) {
  for (size_t cons = 0; !buf->Empty();) {
    auto f = Http3Frame::Decode(buf->View(), &cons);
    if (!f) {
      return true;
    }
    buf->Consume(cons);
    if (!on_frame(*f)) {
      return false;
    }
  }
  return true;
}
U8Vec BuildH3CtrlInit() {
  U8Vec b = Http3Settings{}.EncodeFrame();
  b.insert(b.begin(), uint8_t(kH3StreamControl));
  return b;
}
U8Vec BuildWtPrefix(bool is_uni, uint64_t csid) {
  U8Vec pfx;
  QuicVarInt::AppendAll({is_uni ? kH3StreamWtUni : kWtSignalBidi, csid}, &pfx);
  return pfx;
}
template <typename EmitFn> void DeliverHeadRem(U8View h, U8View r, bool fin, EmitFn&& fn) {
  if (!h.empty() && !r.empty()) {
    fn(h, false);
    fn(r, fin);
  } else if (!h.empty() || !r.empty() || fin) {
    fn(!h.empty() ? h : r, fin);
  }
}
int ParseWtCapsules(moq_detail::MoqReadBuffer* buf, U8View pay, int* close_err) {
  if (!buf->Append(pay, kMaxCapBuf)) {
    buf->Clear();
    return -1;
  }
  for (size_t c = 0; !buf->Empty();) {
    auto cap = WebTransportCapsule::Decode(buf->View(), &c);
    if (!cap) {
      break;
    }
    buf->Consume(c);
    if (cap->type == kWtCapsuleCloseSession) {
      uint32_t code = 0;
      std::string msg;
      *close_err = WebTransportCapsule::DecodeCloseSession(cap->value, &code, &msg) ? int(code) :
          int(kH3GeneralProtoErr);
      return 1;
    }
  }
  return 0;
}
struct H3Stream {
  enum Kind : uint8_t { kUndecided, kControl, kIgnored, kHttp3Req, kWtConnect, kWtData };
  Kind kind = kUndecided;
  bool type_parsed = false, opened = false, hdrs_rx = false, fin_rx = false;
  uint64_t st_type = 0, wt_sid = 0;
  Http3Request req;
  moq_detail::MoqReadBuffer buf, cap_buf;
  U8Vec TakeBuf() {
    const auto v = buf.View();
    U8Vec out(v.begin(), v.end());
    buf.Clear();
    return out;
  }
};
struct H3StreamMux {
  bool loc_ctrl_open = false, peer_set_rx = false;
  uint64_t loc_ctrl_sid = 0;
  std::optional<uint64_t> peer_ctrl_sid;
  Http3Settings peer_set;
  std::map<uint64_t, H3Stream> streams;
  void Reset() { *this = H3StreamMux{}; }
  void Erase(uint64_t sid) { streams.erase(sid); }
  H3Stream* FindOrOpen(uint64_t sid) {
    if (auto it = streams.find(sid); it != streams.end()) {
      return &it->second;
    }
    return streams.size() < kMaxStreams ? &streams.try_emplace(sid).first->second : nullptr;
  }
  template <typename DeliverFn> void DrainEarlyWt(uint64_t csid, DeliverFn&& deliver) {
    for (auto it = streams.begin(); it != streams.end();) {
      auto& st = it->second;
      if (st.kind == H3Stream::kWtData && st.wt_sid == csid && !st.opened) {
        st.opened = true;
        const bool f = st.fin_rx;
        deliver(it->first, (it->first & 2u) != 0, st.TakeBuf(), f);
        if (f) {
          it = streams.erase(it);
          continue;
        }
      }
      ++it;
    }
  }
  bool Classify(uint64_t sid, bool is_srv, bool is_uni, U8View data, H3Stream* st,
                U8View* rem, uint64_t* conn_err, uint64_t* st_err) {
    *conn_err = *st_err = 0;
    const size_t pull = (st->kind == H3Stream::kUndecided && st->buf.Size() < 18)
                            ? std::min<size_t>(data.size(), 18 - st->buf.Size()) : 0;
    if (pull > 0) {
      st->buf.Append(data.subview(0, pull), 64);
    }
    *rem = data.subview(pull);
    if (st->kind != H3Stream::kUndecided) {
      return true;
    }
    if (!st->type_parsed) {
      size_t off = 0;
      if (!QuicVarInt::Read(st->buf.View(), &off, &st->st_type)) {
        EraseIf(st->fin_rx, streams, sid);
        return false;
      }
      if (!is_uni && st->st_type != kWtSignalBidi) {
        if (!is_srv) {
          *st_err = kH3MsgErr;
          Erase(sid);
          return false;
        }
        st->kind = H3Stream::kHttp3Req;
        return true;
      }
      st->type_parsed = true;
      st->buf.Consume(off);
      if (is_uni && st->st_type == kH3StreamControl) {
        if (peer_ctrl_sid && *peer_ctrl_sid != sid) {
          *conn_err = kH3StreamCreateErr;
          return false;
        }
        peer_ctrl_sid = sid;
        st->kind = H3Stream::kControl;
        return true;
      }
      if (is_srv && is_uni && st->st_type == kH3StreamPush) {
        *conn_err = kH3StreamCreateErr;
        return false;
      }
      if (is_uni && st->st_type != kH3StreamWtUni) {
        st->kind = H3Stream::kIgnored;
        return true;
      }
    }
    size_t off = 0;
    if (!QuicVarInt::Read(st->buf.View(), &off, &st->wt_sid)) {
      EraseIf(st->fin_rx, streams, sid);
      return false;
    }
    st->buf.Consume(off);
    st->kind = H3Stream::kWtData;
    return true;
  }
  uint64_t FeedCtrl(H3Stream* st, U8View rem, bool* newly_rx) {
    *newly_rx = false;
    if (st->fin_rx) {
      return kH3ClosedCrit;
    }
    if (!st->buf.Append(rem, kMaxCtrlBuf)) {
      return kH3ExcessLoad;
    }
    const bool prev = peer_set_rx;
    uint64_t err = 0;
    DrainH3Frames(&st->buf, [&](const Http3Frame& f) {
      if (!peer_set_rx) {
        auto p =
            (f.type == kH3FrameSettings) ? Http3Settings::DecodePayload(f.payload) : std::nullopt;
        if (!p) {
          err = (f.type == kH3FrameSettings) ? kH3SettingsErr : kH3MissingSettings;
          return false;
        }
        peer_set = *p;
        peer_set_rx = true;
      } else if (f.type == kH3FrameSettings || f.type == kH3FrameData ||
                 f.type == kH3FrameHeaders || f.type == kH3FramePushPromise || f.type == 0x02ULL ||
                 f.type == 0x06ULL || f.type == 0x08ULL || f.type == 0x09ULL) {
        err = kH3FrameUnexp;
        return false;
      }
      return true;
    });
    *newly_rx = (err == 0 && !prev && peer_set_rx);
    return err;
  }
  template <typename QuicT> void OpenLocalCtrl(QuicT* q) {
    loc_ctrl_open = true;
    loc_ctrl_sid = q->OpenUnidirectionalStream(0, INT64_MAX);
    q->WriteStream(loc_ctrl_sid, BuildH3CtrlInit(), false);
  }
  template <typename StopFn, typename FatalFn, typename SetFn, typename ValFn, typename OpenFn,
      typename DataFn, typename ReqFn> void FeedPeer(uint64_t sid, bool is_srv, ArrayView<const
      uint8_t> data, bool fin, StopFn&& stop_rst, FatalFn&& fatal, SetFn&& on_set, ValFn&& wt_val,
      OpenFn&& wt_open, DataFn&& wt_data, ReqFn&& on_req) {
    const bool is_uni = (sid & 2u) != 0;
    H3Stream* st = FindOrOpen(sid);
    if (!st) {
      stop_rst(sid, kH3ReqRejected, is_uni);
      return;
    }
    st->fin_rx = st->fin_rx || fin;
    if (st->opened && st->kind == H3Stream::kWtData) {
      if (const uint64_t e = wt_val(sid, is_uni, st->wt_sid, true); e != 0) {
        Erase(sid);
        stop_rst(sid, e, is_uni);
      } else {
        if (!data.empty() || fin) {
          wt_data(st->wt_sid, sid, data, fin);
        }
        EraseIf(fin, streams, sid);
      }
      return;
    }
    U8View rem;
    uint64_t cerr = 0, serr = 0;
    if (!Classify(sid, is_srv, is_uni, data, st, &rem, &cerr, &serr)) {
      if (cerr != 0) {
        fatal(cerr);
      } else if (serr != 0) {
        stop_rst(sid, serr, false);
      }
    } else if (st->kind == H3Stream::kControl) {
      bool newly_rx = false;
      if (const uint64_t e = FeedCtrl(st, rem, &newly_rx); e != 0) {
        fatal(e);
      } else if (newly_rx) {
        on_set();
      }
    } else if (st->kind == H3Stream::kWtData) {
      const uint64_t verr = wt_val(sid, is_uni, st->wt_sid, false);
      if (verr == uint64_t(-1)) {
        if (!st->buf.Append(rem, kMaxEarlyBuf)) {
          Erase(sid);
          stop_rst(sid, kWtBufRejected, is_uni);
        }
      } else if (verr != 0) {
        Erase(sid);
        stop_rst(sid, verr, is_uni);
      } else {
        const bool dfin = st->fin_rx;
        const auto hb = st->TakeBuf();
        if (!std::exchange(st->opened, true)) {
          wt_open(st->wt_sid, sid, is_uni);
        }
        DeliverHeadRem(hb, rem, dfin, [&](U8View c, bool f) { wt_data(st->wt_sid, sid, c, f); });
        EraseIf(dfin, streams, sid);
      }
    } else if (st->kind == H3Stream::kIgnored) {
      st->buf.Clear();
      EraseIf(st->fin_rx, streams, sid);
    } else {
      on_req(sid, st, rem);
    }
  }
};

}  // namespace

U8Vec QpackCodec::HuffmanEncode(std::string_view plain) {
  U8Vec out;
  out.reserve(plain.size());
  uint64_t bits = 0;
  uint32_t cnt = 0;
  for (unsigned char ch : plain) {
    const HuffSym s = kRfc7541Huffman[ch];
    bits = (bits << s.bit_len) | s.code;
    for (cnt += s.bit_len; cnt >= 8;) {
      cnt -= 8;
      out.push_back(uint8_t((bits >> cnt) & 0xFFu));
    }
  }
  if (cnt > 0) {
    const uint32_t pad = 8 - cnt;
    out.push_back(uint8_t(((bits << pad) | ((uint64_t{1} << pad) - 1)) & 0xFFu));
  }
  return out;
}
bool QpackCodec::HuffmanDecode(U8View encoded, std::string* out_plain) {
  out_plain->clear();
  out_plain->reserve(encoded.size() * 2);
  const auto& tbl = GetHuffTbl();
  uint16_t state = 0;
  for (uint8_t byte : encoded) {
    const HuffStep st = tbl.steps[state][byte];
    if (st.cnt == 0xFFu || out_plain->size() + st.cnt > 256 * 1024) {
      return false;
    }
    if (st.cnt >= 1) {
      out_plain->push_back(char(st.s0));
      if (st.cnt == 2) {
        out_plain->push_back(char(st.s1));
      }
    }
    state = st.next;
  }
  return tbl.eos[state] != 0;
}
U8Vec QpackCodec::EncodeFieldSection(const std::vector<HttpHeaderField>& headers,
                                                    bool use_huffman) {
  U8Vec out = {0x00u, 0x00u};
  out.reserve(64 + headers.size() * 24);
  for (const auto& h : headers) {
    const std::string low = ToLowerAscii(h.name);
    int exact = -1, nidx = -1;
    for (int i = 0; i < 99; ++i) {
      if (low == kQpackStaticTable[i].name) {
        nidx = nidx < 0 ? i : nidx;
        if (h.value == kQpackStaticTable[i].value) {
          exact = i;
          break;
        }
      }
    }
    if (exact >= 0) {
      PutPrefInt(uint64_t(exact), 6, 0xC0u, &out);
    } else {
      if (nidx >= 0) {
        PutPrefInt(uint64_t(nidx), 4, 0x50u, &out);
      } else {
        PutQpackStr(low, 3, 0x20u, 0x08u, use_huffman, &out);
      }
      PutQpackStr(h.value, 7, 0x00u, 0x80u, use_huffman, &out);
    }
  }
  return out;
}
bool QpackCodec::DecodeFieldSection(U8View data, std::vector<HttpHeaderField>*
    out_headers, size_t max_field_section_size) {
  out_headers->clear();
  size_t off = 0, tot = 0;
  uint64_t req_ins = 0, dbase = 0;
  if (data.size() > max_field_section_size || !GetPrefInt(data, &off, 8, &req_ins) ||
      !GetPrefInt(data, &off, 7, &dbase) || req_ins != 0) { return false; }
  auto push = [&](HttpHeaderField&& h) {
    const size_t sz = h.name.size() + h.value.size() + 32;
    if (sz > max_field_section_size || tot > max_field_section_size - sz) {
      return false;
    }
    tot += sz;
    out_headers->push_back(std::move(h));
    return true;
  };
  while (off < data.size()) {
    const uint8_t b = data[off];
    uint64_t idx = 0;
    std::string nm, val;
    if ((b & 0x80u) != 0) {
      if ((b & 0x40u) == 0 || !GetPrefInt(data, &off, 6, &idx) || idx >= 99 ||
          !push({kQpackStaticTable[idx].name, kQpackStaticTable[idx].value})) { return false; }
    } else if ((b & 0xC0u) == 0x40u) {
      if ((b & 0x10u) == 0 || !GetPrefInt(data, &off, 4, &idx) || idx >= 99 ||
          !GetQpackStr(data, &off, 7, 0x80u, &val) ||
          !push({kQpackStaticTable[idx].name, std::move(val)})) { return false; }
    } else if ((b & 0xE0u) == 0x20u && GetQpackStr(data, &off, 3, 0x08u, &nm) &&
               GetQpackStr(data, &off, 7, 0x80u, &val) &&
               push({ToLowerAscii(nm), std::move(val)})) {
      continue;
    } else {
      return false;
    }
  }
  return true;
}
void Http3Frame::Append(uint64_t type, U8View p, U8Vec* out) {
  QuicVarInt::Append(type, out);
  QuicVarInt::Append(p.size(), out);
  out->insert(out->end(), p.begin(), p.end());
}
std::optional<Http3Frame> Http3Frame::Decode(U8View data, size_t* consumed) {
  size_t off = 0;
  uint64_t t = 0, len = 0;
  if (!QuicVarInt::Read(data, &off, &t) || !QuicVarInt::Read(data, &off, &len) ||
      len > data.size() - off) { return std::nullopt; }
  *consumed = off + size_t(len);
  return Http3Frame{t, U8Vec(data.data() + off, data.data() + *consumed)};
}
U8Vec Http3Settings::EncodeFrame() const {
  U8Vec body, frame;
  body.reserve(64);
  auto put = [&](bool c, uint64_t id, uint64_t v) {
    if (c) {
      QuicVarInt::AppendAll({id, v}, &body);
    }
  };
  put(true, kSetQpackCap, qpack_max_table_capacity);
  put(true, kSetMaxFieldSz, max_field_section_size);
  put(true, kSetQpackBlocked, qpack_blocked_streams);
  put(enable_connect_protocol, kSetConnectProto, 1);
  put(h3_datagram, kSetH3Dgram, 1);
  put(h3_datagram, kSetH3Dgram00, 1);
  for (const auto& [id, v] : std::initializer_list<std::pair<uint64_t, uint64_t>>{
           {kSetWtMaxSess, wt_max_sessions}, {kSetWtMaxSess07, wt_max_sessions},
           {kSetWtLegacy, 1}, {kSetWtInitMaxData, wt_initial_max_data},
           {kSetWtInitMaxUni, wt_initial_max_streams_uni},
           {kSetWtInitMaxBidi, wt_initial_max_streams_bidi}}) {
    put(wt_max_sessions > 0, id, v);
  }
  Http3Frame::Append(kH3FrameSettings, body, &frame);
  return frame;
}
std::optional<Http3Settings> Http3Settings::DecodePayload(U8View payload) {
  Http3Settings s{0, 65536, 0, false, false, 0, 0, 0, 0};
  std::set<uint64_t> seen;
  for (size_t off = 0; off < payload.size();) {
    uint64_t id = 0, val = 0;
    if (!QuicVarInt::Read(payload, &off, &id) || !QuicVarInt::Read(payload, &off, &val) ||
        !seen.insert(id).second || id == 0x00 || (id >= 0x02 && id <= 0x05) ||
        ((id == kSetConnectProto || id == kSetH3Dgram || id == kSetH3Dgram00 ||
            id == kSetWtLegacy) && val > 1)) { return std::nullopt; }
    for (const auto& [k, dst] : std::initializer_list<std::pair<uint64_t, uint64_t*>>{
             {kSetQpackCap, &s.qpack_max_table_capacity},
                 {kSetMaxFieldSz, &s.max_field_section_size},
             {kSetQpackBlocked, &s.qpack_blocked_streams},
                 {kSetWtInitMaxData, &s.wt_initial_max_data},
             {kSetWtInitMaxUni, &s.wt_initial_max_streams_uni},
             {kSetWtInitMaxBidi, &s.wt_initial_max_streams_bidi}}) {
      if (id == k) {
        *dst = val;
      }
    }
    s.enable_connect_protocol = s.enable_connect_protocol || (id == kSetConnectProto && val == 1);
    s.h3_datagram = s.h3_datagram || ((id == kSetH3Dgram || id == kSetH3Dgram00) && val == 1);
    if (id == kSetWtMaxSess || id == kSetWtMaxSess07 || (id == kSetWtLegacy && val == 1)) {
      s.wt_max_sessions = std::max(s.wt_max_sessions, id == kSetWtLegacy ? uint64_t{1} : val);
    }
  }
  return s;
}
U8Vec WebTransportCapsule::EncodeCloseSession(uint32_t code, std::string_view msg) {
  const size_t n = std::min<size_t>(msg.size(), 1024);
  U8Vec val(4 + n);
  WriteBigEndian32(val.data(), code);
  std::copy_n(msg.data(), n, reinterpret_cast<char*>(val.data() + 4));
  return Encode(kWtCapsuleCloseSession, val);
}
bool WebTransportCapsule::DecodeCloseSession(U8View val, uint32_t* code, std::string* msg) {
  if (val.size() < 4 || val.size() > 1028) {
    return false;
  }
  *code = ReadBigEndian32(val.data());
  msg->assign(reinterpret_cast<const char*>(val.data() + 4), val.size() - 4);
  return true;
}
std::string FormatWtAvailableProtocols(const std::vector<std::string>& protos) {
  std::string out;
  for (size_t i = 0; i < protos.size(); ++i) {
    out += (i > 0 ? ", " : "") + FormatWtProto(protos[i]);
  }
  return out;
}
std::vector<std::string> ParseWtAvailableProtocols(std::string_view fv) {
  std::vector<std::string> out;
  for (size_t i = 0; i < fv.size();) {
    while (i < fv.size() && (fv[i] == ' ' || fv[i] == '\t' || fv[i] == ',')) {
      ++i;
    }
    if (i >= fv.size()) {
      break;
    }
    if (fv[i] == '"') {
      std::string item;
      bool closed = false;
      for (++i; i < fv.size() && !closed;) {
        if (fv[i] == '\\' && i + 1 < fv.size()) {
          item.push_back(fv[i + 1]);
          i += 2;
        } else if (!(closed = (fv[i++] == '"'))) {
          item.push_back(fv[i - 1]);
        }
      }
      if (!closed) {
        return {};
      }
      PushIf(!item.empty(), out, std::move(item));
    } else {
      const size_t s = i;
      while (i < fv.size() && fv[i] != ',' && fv[i] != ';' && fv[i] != ' ') {
        ++i;
      }
      if (i > s) {
        out.emplace_back(fv.substr(s, i - s));
      }
    }
    while (i < fv.size() && fv[i] != ',') {
      ++i;
    }
  }
  return out;
}
namespace {

struct WtClientImpl final : WebTransportClientEngine::Impl, IMoqQuicEngineObserver {
  struct H3RespSt {
    WebTransportClientEngine::Http3ResponseCallback cb;
    moq_detail::MoqReadBuffer rx_buf;
    Http3Response resp;
  };
  std::shared_ptr<IMoqQuicEngine> quic;
  std::atomic<IMoqQuicEngineObserver*> obs{nullptr};
  mutable std::mutex mu;
  std::string authority, path, neg_wt_proto;
  bool explicit_auth = false, quic_up = false, conn_sent = false;
  std::atomic<bool> wt_up{false}, closed{false}, disc_sent{false}, peer_dgram{true};
  std::atomic<int> close_err{0};
  std::atomic<uint64_t> csid{0};
  std::vector<std::string> avail_protos;
  moq_detail::MoqReadBuffer conn_rx, cap_rx;
  H3StreamMux mux;
  std::map<uint64_t, H3RespSt> h3_resps;
  WtClientImpl(std::shared_ptr<IMoqQuicEngine> q, std::string auth, std::string p,
      std::vector<std::string> protos) : quic(std::move(q)), authority(auth.empty() ?
      "127.0.0.1:4433" : auth), path(p.empty() ? "/moq" : std::move(p)),
      explicit_auth(!auth.empty()), avail_protos(std::move(protos)) {
    if (quic) {
      quic->SetObserver(this);
    }
  }
  ~WtClientImpl() override {
    obs.store(nullptr, kMoRel);
    if (quic) {
      quic->SetObserver(nullptr);
    }
    Close(0);
  }
  template <typename Fn> void Obs(Fn&& fn) {
    if (auto* o = obs.load(kMoAcq)) {
      fn(o);
    }
  }
  void FatalClose(uint64_t qerr, int oerr) {
    closed.store(true, kMoRel);
    wt_up.store(false, kMoRel);
    close_err.store(oerr, kMoRel);
    QuicCloseIf(quic, qerr);
    if (!disc_sent.exchange(true, kMoAr)) {
      Obs([oerr](auto* o) { o->OnQuicDisconnected(oerr); });
    }
  }
  void TryConnect() {
    if (!quic_up || !mux.peer_set_rx || conn_sent || closed.load(kMoAcq)) {
      return;
    }
    if (mux.peer_set.wt_max_sessions == 0 || !mux.peer_set.enable_connect_protocol) {
      return FatalClose(kH3SettingsErr, int(kH3SettingsErr));
    }
    const uint64_t id = quic->OpenBidirectionalStream();
    csid.store(id, kMoRel);
    conn_sent = true;
    std::vector<HttpHeaderField> hdrs = {{":method", "CONNECT"}, {":scheme", "https"},
                                         {":authority", authority}, {":path", path},
                                         {":protocol", "webtransport"}};
    PushIf(!avail_protos.empty(), hdrs,
           {"wt-available-protocols", FormatWtAvailableProtocols(avail_protos)});
    hdrs.push_back({"sec-webtransport-http3-draft02", "1"});
    quic->WriteStream(id, EncodeH3Msg(hdrs), false);
  }
  void OnConnBytes(U8View data, bool fin) {
    if (!conn_rx.Append(data, kMaxHdrBytes + kMaxCapBuf)) {
      conn_rx.Clear();
      return FatalClose(kH3ExcessLoad, int(kH3ExcessLoad));
    }
    int fail_err = 0;
    bool fail = false;
    DrainH3Frames(&conn_rx, [&](const Http3Frame& f) {
      if (f.type == kH3FrameHeaders && !wt_up.load(kMoRlx)) {
        Http3Response r{0, {}, {}};
        bool saw_p = false;
        std::vector<std::string> lst;
        if (!ParseH3Hdrs(f.payload, nullptr, &r, &saw_p, &lst)) {
          fail_err = int(kH3MsgErr);
          return !(fail = true);
        }
        const std::string chosen = lst.empty() ? std::string{} : lst.front();
        if (saw_p && (lst.empty() || (!avail_protos.empty() && std::find(avail_protos.begin(),
            avail_protos.end(), chosen) == avail_protos.end()))) {
          fail_err = int(kH3GeneralProtoErr);
          return !(fail = true);
        }
        if (r.status < 200 || r.status >= 300) {
          fail_err = r.status > 0 ? r.status : int(kH3ReqRejected);
          return !(fail = true);
        }
        {
          std::lock_guard<std::mutex> lk(mu);
          neg_wt_proto = chosen;
        }
        wt_up.store(true, kMoRel);
      } else if (f.type == kH3FrameData) {
        int cerr = 0;
        if (const int rc = ParseWtCapsules(&cap_rx, f.payload, &cerr); rc != 0) {
          fail_err = rc < 0 ? int(kH3ExcessLoad) : cerr;
          return !(fail = true);
        }
      }
      return true;
    });
    if (fail || fin) {
      FatalClose(kH3NoError, fail ? fail_err : close_err.load(kMoRlx));
    }
  }
  std::string NegProto() const override {
    std::lock_guard<std::mutex> lk(mu);
    return neg_wt_proto;
  }
  void SetObs(IMoqQuicEngineObserver* o) override {
    obs.store(o, kMoRel);
    if (!o && quic) {
      quic->SetObserver(nullptr);
      quic->SetObserver(this);
    }
  }
  int Connect(const std::string& host, uint16_t port) override {
    if (!quic) {
      return RTC_ERR_NOT_INITIALIZED;
    }
    quic->SetObserver(this);
    if (!explicit_auth || authority.empty()) {
      authority = (!host.empty() && host.front() != '[' && host.find(':') != std::string::npos) ?
          ("[" + host + "]:" + std::to_string(port)) : (host + ":" + std::to_string(port));
    }
    quic_up = conn_sent = false;
    wt_up.store(false, kMoRel);
    closed.store(false, kMoRel);
    disc_sent.store(false, kMoRel);
    peer_dgram.store(true, kMoRel);
    close_err.store(0, kMoRel);
    csid.store(0, kMoRel);
    conn_rx.Clear();
    cap_rx.Clear();
    mux.Reset();
    {
      std::lock_guard<std::mutex> lk(mu);
      neg_wt_proto.clear();
      h3_resps.clear();
    }
    return quic->Connect(host, port, "h3");
  }
  void Close(uint64_t code) override {
    if (!closed.exchange(true, kMoAr) && quic) {
      if (wt_up.exchange(false, kMoAr)) {
        quic->WriteStream(csid.load(kMoAcq), CloseSessFrm(code), true);
      }
      quic->Close(kH3NoError);
    }
  }
  int SendH3Req(const Http3Request& req,
                WebTransportClientEngine::Http3ResponseCallback on_resp) override {
    if (!quic || closed.load(kMoAcq)) {
      return !quic ? RTC_ERR_NOT_INITIALIZED : RTC_ERR_NOT_CONNECTED;
    }
    const uint64_t sid = quic->OpenBidirectionalStream();
    std::vector<HttpHeaderField> hdrs = {
        {":method", req.method}, {":scheme", req.scheme.empty() ? "https" : req.scheme},
        {":authority", req.authority.empty() ? authority : req.authority},
        {":path", req.path.empty() ? "/" : req.path}};
    PushIf(!req.protocol.empty(), hdrs, {":protocol", req.protocol});
    hdrs.insert(hdrs.end(), req.headers.begin(), req.headers.end());
    {
      std::lock_guard<std::mutex> lk(mu);
      h3_resps[sid].cb = std::move(on_resp);
    }
    quic->WriteStream(sid, EncodeH3Msg(hdrs, req.body), true);
    return RTC_OK;
  }
  uint64_t OpenWt(bool is_uni, uint8_t prio, int64_t order) override {
    if (!quic || closed.load(kMoAcq)) {
      return UINT64_MAX;
    }
    const uint64_t sid =
        is_uni ? quic->OpenUnidirectionalStream(prio, order) : quic->OpenBidirectionalStream();
    quic->WriteStream(sid, BuildWtPrefix(is_uni, csid.load(kMoAcq)), false);
    return sid;
  }
  int SendDg(U8View d) override {
    return WtSendDg(quic, !closed.load(kMoAcq) && wt_up.load(kMoAcq), peer_dgram.load(kMoAcq),
                    csid.load(kMoAcq), d);
  }
  size_t MaxDg() const override { return WtMaxDg(quic, peer_dgram.load(kMoAcq)); }
  void OnQuicConnected() override {
    quic_up = true;
    mux.OpenLocalCtrl(quic.get());
    TryConnect();
  }
  void OnQuicDisconnected(int error_code) override {
    quic_up = false;
    wt_up.store(false, kMoRel);
    const int ce = close_err.load(kMoAcq), err = (error_code == 0 && ce != 0) ? ce : error_code;
    if (!disc_sent.exchange(true, kMoAr)) {
      Obs([err](auto* o) { o->OnQuicDisconnected(err); });
    }
  }
  void OnStreamOpened(uint64_t sid, bool uni) override {
    if (!closed.load(kMoAcq) && (sid & 1u) != 0 && !mux.FindOrOpen(sid)) {
      WtStopReset(quic, sid, kH3ReqRejected, uni);
    }
  }
  void OnStreamData(uint64_t sid, U8View data, bool fin) override {
    if (closed.load(kMoAcq)) {
      return;
    }
    const uint64_t cur_csid = csid.load(kMoAcq);
    if ((sid & 3u) == 0) {
      if (conn_sent && sid == cur_csid) {
        const bool was_up = wt_up.load(kMoRlx);
        OnConnBytes(data, fin);
        if (!was_up && wt_up.load(kMoAcq)) {
          Obs([](auto* o) { o->OnQuicConnected(); });
          mux.DrainEarlyWt(cur_csid, [&](uint64_t id, bool su, U8Vec&& b, bool f) {
            Obs([&](auto* o) {
              o->OnStreamOpened(id, su);
              if (!b.empty() || f) {
                o->OnStreamData(id, b, f);
              }
            });
          });
        }
        return;
      }
      WebTransportClientEngine::Http3ResponseCallback done_cb;
      Http3Response done_resp;
      bool handled_h3 = false, ovf = false;
      {
        std::lock_guard<std::mutex> lk(mu);
        if (auto hit = h3_resps.find(sid); hit != h3_resps.end()) {
          handled_h3 = true;
          auto& rst = hit->second;
          if (!(ovf = !rst.rx_buf.Append(data, kMaxBodyBytes + kMaxHdrBytes))) {
            DrainH3Frames(&rst.rx_buf, [&](const Http3Frame& f) {
              if (f.type == kH3FrameHeaders) {
                ParseH3Hdrs(f.payload, nullptr, &rst.resp);
              } else if (f.type == kH3FrameData) {
                if ((ovf = rst.resp.body.size() + f.payload.size() > kMaxBodyBytes)) {
                  return false;
                }
                rst.resp.body.insert(rst.resp.body.end(), f.payload.begin(), f.payload.end());
              }
              return true;
            });
          }
          if (ovf || fin) {
            if (!ovf) {
              done_cb = std::move(rst.cb);
              done_resp = std::move(rst.resp);
            }
            h3_resps.erase(hit);
          }
        }
      }
      if (!handled_h3) {
        Obs([&](auto* o) { o->OnStreamData(sid, data, fin); });
      } else if (ovf) {
        QuicResetIf(quic, sid, kH3ExcessLoad);
      } else if (done_cb) {
        done_cb(done_resp);
      }
      return;
    }
    const bool is_up = wt_up.load(kMoAcq);
    mux.FeedPeer(sid, false, data, fin,
        [this](uint64_t id, uint64_t e, bool u) { WtStopReset(quic, id, e, u); },
        [this](uint64_t e) { FatalClose(e, int(e)); }, [this]() {
          peer_dgram.store(mux.peer_set.h3_datagram, kMoRel);
          TryConnect();
        }, [&](uint64_t, bool, uint64_t wsid, bool) -> uint64_t {
          return (conn_sent && wsid != cur_csid) ? kWtBufRejected : (is_up ? 0 : uint64_t(-1));
        },
        [this](uint64_t, uint64_t id, bool u) { Obs([&](auto* o) { o->OnStreamOpened(id, u); }); },
        [this](uint64_t, uint64_t id, U8View c, bool f) {
          Obs([&](auto* o) { o->OnStreamData(id, c, f); });
        }, [](uint64_t, H3Stream*, U8View) {});
  }
  void OnStreamReset(uint64_t sid, uint64_t err) override {
    if (mux.peer_ctrl_sid == sid) {
      FatalClose(kH3ClosedCrit, int(kH3ClosedCrit));
    } else if (conn_sent && sid == csid.load(kMoAcq)) {
      FatalClose(kH3NoError, int(err));
    } else {
      mux.Erase(sid);
      Obs([sid, c = ToWtErr(err)](auto* o) { o->OnStreamReset(sid, c); });
    }
  }
  void OnStreamStopSending(uint64_t sid, uint64_t err) override {
    if (mux.loc_ctrl_open && sid == mux.loc_ctrl_sid) {
      FatalClose(kH3ClosedCrit, int(kH3ClosedCrit));
    } else {
      Obs([sid, c = ToWtErr(err)](auto* o) { o->OnStreamStopSending(sid, c); });
    }
  }
  void OnDatagramReceived(U8View data) override {
    uint64_t id = 0;
    U8View pay;
    if (!closed.load(kMoAcq) && wt_up.load(kMoAcq) && DecodeH3Dgram(data, &id, &pay) &&
        id == csid.load(kMoAcq)) {
      Obs([pay](auto* o) { o->OnDatagramReceived(pay); });
    }
  }
};
struct SrvConnImpl final : Http3ServerConnection::Impl,
                           std::enable_shared_from_this<SrvConnImpl> {
  class WtSess final : public QuicServerSessionHandle {
   public:
    WtSess(uint64_t vid, uint64_t csid, std::string proto, std::weak_ptr<SrvConnImpl> own,
           std::shared_ptr<QuicServerSessionHandle> q, bool dg)
        : vid_(vid), csid_(csid), proto_(std::move(proto)), owner_(std::move(own)),
          q_(std::move(q)), dgram_(dg) {}
    uint64_t session_id() const override { return vid_; }
    std::string negotiated_alpn() const override { return proto_; }
    void MarkClosed() noexcept { closed_.store(true, kMoRel); }
    bool is_closed() const noexcept { return closed_.load(kMoAcq); }
    void SetPeerDgram(bool en) { dgram_.store(en, kMoRel); }
    uint64_t OpenBidirectionalStream() override { return OpenImpl(false, 0, 0); }
    uint64_t OpenUnidirectionalStream(uint8_t p,
        int64_t o) override { return OpenImpl(true, p, o); }
    int WriteStream(uint64_t sid, U8View data, bool fin) override {
      if (!q_ || is_closed()) {
        return -1;
      }
      const int rc = q_->WriteStream(sid, data, fin);
      if (fin && (sid & 2u) != 0) {
        EraseSrv(sid);
      }
      return rc;
    }
    void ResetStream(uint64_t sid, uint64_t err) override {
      EraseSrv(sid);
      QuicResetIf(q_, sid, WebTransportCodeToHttp3Code(uint32_t(err)));
    }
    void StopSending(uint64_t sid, uint64_t err) override {
      QuicStopIf(q_, sid, WebTransportCodeToHttp3Code(uint32_t(err)));
    }
    int SendDatagram(U8View d) override {
      return WtSendDg(q_, !is_closed(), dgram_.load(kMoAcq), csid_, d);
    }
    size_t max_datagram_size() const override { return WtMaxDg(q_, dgram_.load(kMoAcq)); }
    QuicCongestionSnapshot GetCongestionSnapshot() const override {
      return q_ ? q_->GetCongestionSnapshot() : QuicCongestionSnapshot{};
    }
    void Close(uint64_t code) override {
      if (!q_ || closed_.exchange(true, kMoAr)) {
        return;
      }
      q_->WriteStream(csid_, CloseSessFrm(code), true);
      if (auto p = owner_.lock()) {
        const uint64_t id = csid_;
        if (p->net_q && !p->net_q->IsCurrent() && !p->net_q->IsStopped()) {
          p->net_q->PostTask([p, id, err = int(code)]() { p->TerminateWt(id, err); });
        } else if (!p->net_q || p->net_q->IsCurrent()) {
          p->TerminateWt(id, int(code));
        }
      }
    }
   private:
    void EraseSrv(uint64_t sid) {
      if (auto p = owner_.lock()) {
        std::lock_guard<std::mutex> lk(p->srv_mu);
        p->srv_map.erase(sid);
      }
    }
    uint64_t OpenImpl(bool is_uni, uint8_t prio, int64_t order) {
      if (!q_ || is_closed()) {
        return UINT64_MAX;
      }
      const uint64_t sid =
          is_uni ? q_->OpenUnidirectionalStream(prio, order) : q_->OpenBidirectionalStream();
      if (auto p = owner_.lock()) {
        std::lock_guard<std::mutex> lk(p->srv_mu);
        p->srv_map[sid] = csid_;
      }
      q_->WriteStream(sid, BuildWtPrefix(is_uni, csid_), false);
      return sid;
    }
    const uint64_t vid_, csid_;
    const std::string proto_;
    std::weak_ptr<SrvConnImpl> owner_;
    std::shared_ptr<QuicServerSessionHandle> q_;
    std::atomic<bool> closed_{false}, dgram_{true};
  };
  std::shared_ptr<QuicServerSessionHandle> raw_quic;
  IQuicServerVisitor* wt_vis = nullptr;
  std::vector<std::string> sup_protos;
  Http3ServerConnection::Http3RequestHandler http_cb;
  TaskQueueBoost* net_q = nullptr;
  bool conn_closed = false;
  H3StreamMux mux;
  std::map<uint64_t, std::shared_ptr<WtSess>> wt_sess;
  mutable std::mutex srv_mu;
  std::map<uint64_t, uint64_t> srv_map;
  SrvConnImpl(std::shared_ptr<QuicServerSessionHandle> q, IQuicServerVisitor* vis,
              std::vector<std::string> protos, Http3ServerConnection::Http3RequestHandler cb,
              TaskQueueBoost* nq)
      : raw_quic(std::move(q)), wt_vis(vis), sup_protos(std::move(protos)),
        http_cb(std::move(cb)), net_q(nq) {}
  void Shutdown(int err, bool close_raw) {
    if (conn_closed && close_raw) {
      return;
    }
    conn_closed = true;
    auto active = std::move(wt_sess);
    wt_sess.clear();
    mux.Reset();
    {
      std::lock_guard<std::mutex> lk(srv_mu);
      srv_map.clear();
    }
    for (const auto& [_, ws] : active) {
      ws->MarkClosed();
    }
    if (close_raw) {
      QuicCloseIf(raw_quic, uint64_t(err));
    }
    for (const auto& [_, ws] : active) {
      if (wt_vis) {
        wt_vis->OnServerSessionDisconnected(ws->session_id(), err);
      }
    }
  }
  void RejectCsid(uint64_t csid, uint64_t err, bool clean_srv) {
    if (clean_srv) {
      std::vector<uint64_t> sids;
      {
        std::lock_guard<std::mutex> lk(srv_mu);
        for (auto it = srv_map.begin(); it != srv_map.end();) {
          if (it->second == csid) {
            sids.push_back(it->first);
            it = srv_map.erase(it);
          } else {
            ++it;
          }
        }
      }
      for (uint64_t sid : sids) {
        QuicResetIf(raw_quic, sid, err);
        if ((sid & 2u) == 0) {
          QuicStopIf(raw_quic, sid, err);
        }
      }
    }
    for (auto it = mux.streams.begin(); it != mux.streams.end();) {
      if (it->second.kind == H3Stream::kWtData && it->second.wt_sid == csid) {
        WtStopReset(raw_quic, it->first, err, (it->first & 2u) != 0);
        it = mux.streams.erase(it);
      } else {
        ++it;
      }
    }
  }
  void TerminateWt(uint64_t csid, int err) {
    if (auto it = wt_sess.find(csid); it != wt_sess.end()) {
      auto ws = it->second;
      ws->MarkClosed();
      wt_sess.erase(it);
      RejectCsid(csid, kWtSessGone, true);
      if (wt_vis) {
        wt_vis->OnServerSessionDisconnected(ws->session_id(), err);
      }
    }
  }
  bool SelectProto(const std::vector<std::string>& off, bool saw, std::string* ch, bool* em) const {
    *em = false;
    if (!off.empty()) {
      for (const auto& o : off) {
        if (sup_protos.empty() ||
            std::find(sup_protos.begin(), sup_protos.end(), o) != sup_protos.end()) {
          *ch = o;
          return (*em = true);
        }
      }
      return false;
    }
    if (!saw && !sup_protos.empty()) {
      *ch = sup_protos.front();
    }
    return !saw || sup_protos.empty();
  }
  void OnReqOrConn(uint64_t sid, H3Stream* st, bool fin) {
    auto fail = [&](const char* status_str, uint64_t rst_err) {
      if (status_str && raw_quic) {
        raw_quic->WriteStream(sid, EncodeH3Msg({{":status", status_str}}), true);
      } else {
        QuicResetIf(raw_quic, sid, rst_err);
      }
      RejectCsid(sid, kWtBufRejected, false);
      mux.Erase(sid);
    };
    const bool ok = DrainH3Frames(&st->buf, [&](const Http3Frame& f) {
      if (f.type == kH3FrameHeaders && !st->hdrs_rx) {
        std::vector<std::string> offered;
        bool saw_hdr = false;
        if (!ParseH3Hdrs(f.payload, &st->req, nullptr, &saw_hdr, &offered)) {
          fail(nullptr, kH3MsgErr);
          return false;
        }
        st->hdrs_rx = true;
        if (st->req.method == "CONNECT" && st->req.protocol == "webtransport") {
          std::string chosen;
          bool emit = false;
          if (wt_sess.size() >= Http3Settings{}.wt_max_sessions ||
              !SelectProto(offered, saw_hdr, &chosen, &emit)) {
            fail(wt_sess.size() >= Http3Settings{}.wt_max_sessions ? "429" : "406", 0);
            return false;
          }
          st->kind = H3Stream::kWtConnect;
          std::vector<HttpHeaderField> rh = {{":status", "200"},
                                             {"sec-webtransport-http3-draft", "draft02"}};
          PushIf(emit && !chosen.empty(), rh, {"wt-protocol", FormatWtProto(chosen)});
          raw_quic->WriteStream(sid, EncodeH3Msg(rh), false);
          auto ws = std::make_shared<WtSess>(AllocWtVirtualSid(), sid, chosen, weak_from_this(),
              raw_quic, !mux.peer_set_rx || mux.peer_set.h3_datagram);
          wt_sess.emplace(sid, ws);
          if (wt_vis) {
            wt_vis->OnServerSessionConnected(ws);
          }
          if (wt_sess.count(sid) && wt_vis) {
            const uint64_t vsid = ws->session_id();
            mux.DrainEarlyWt(sid, [&](uint64_t id, bool su, U8Vec&& b, bool fr) {
              wt_vis->OnServerStreamOpened(vsid, id, su);
              if (!b.empty() || fr) {
                wt_vis->OnServerStreamData(vsid, id, b, fr);
              }
            });
          }
        } else {
          RejectCsid(sid, kWtBufRejected, false);
        }
      } else if (f.type == kH3FrameData) {
        if (!st->hdrs_rx) {
          fail(nullptr, kH3FrameUnexp);
          return false;
        }
        if (st->kind == H3Stream::kWtConnect) {
          int cerr = 0;
          if (const int rc = ParseWtCapsules(&st->cap_buf, f.payload, &cerr); rc != 0) {
            if (rc > 0) {
              raw_quic->WriteStream(sid, {}, true);
            } else {
              QuicResetIf(raw_quic, sid, kH3ExcessLoad);
            }
            TerminateWt(sid, rc > 0 ? cerr : int(kH3ExcessLoad));
            mux.Erase(sid);
            return false;
          }
        } else if (st->req.body.size() + f.payload.size() > kMaxBodyBytes) {
          QuicResetIf(raw_quic, sid, kH3ExcessLoad);
          mux.Erase(sid);
          return false;
        } else {
          st->req.body.insert(st->req.body.end(), f.payload.begin(), f.payload.end());
        }
      }
      return true;
    });
    if (!ok || !fin) {
      return;
    }
    if (st->kind == H3Stream::kWtConnect) {
      raw_quic->WriteStream(sid, {}, true);
      TerminateWt(sid, 0);
    } else if (st->kind == H3Stream::kHttp3Req && st->hdrs_rx) {
      const std::string def_b = R"({"protocol":"h3","webtransport":true})";
      Http3Response resp = http_cb ? http_cb(st->req)
                                   : Http3Response{200, {{"content-type", "application/json"}},
                                                   {def_b.begin(), def_b.end()}};
      std::vector<HttpHeaderField> rh = {{":status", std::to_string(resp.status)}};
      rh.insert(rh.end(), resp.headers.begin(), resp.headers.end());
      raw_quic->WriteStream(sid, EncodeH3Msg(rh, resp.body), true);
    }
    mux.Erase(sid);
  }
  void Start() override {
    if (raw_quic && !conn_closed) {
      mux.OpenLocalCtrl(raw_quic.get());
    }
  }
  void OnDisc(int err) override { Shutdown(err, false); }
  void OnOpen(uint64_t sid, bool uni) override {
    if (!conn_closed && !mux.FindOrOpen(sid)) {
      WtStopReset(raw_quic, sid, kH3ReqRejected, uni);
    }
  }
  void OnData(uint64_t sid, U8View data, bool fin) override {
    if (conn_closed) {
      return;
    }
    if ((sid & 3u) == 1u) {
      std::optional<uint64_t> sc;
      {
        std::lock_guard<std::mutex> lk(srv_mu);
        if (auto sit = srv_map.find(sid); sit != srv_map.end()) {
          sc = sit->second;
          EraseIf(fin, srv_map, sit);
        }
      }
      if (sc && wt_sess.count(*sc) && wt_vis) {
        wt_vis->OnServerStreamData(wt_sess[*sc]->session_id(), sid, data, fin);
      }
      return;
    }
    mux.FeedPeer(sid, true, data, fin,
        [this](uint64_t id, uint64_t e, bool u) { WtStopReset(raw_quic, id, e, u); },
        [this](uint64_t e) { Shutdown(int(e), true); }, [this]() {
          for (auto& [_, ws] : wt_sess) {
            ws->SetPeerDgram(mux.peer_set.h3_datagram);
          }
        }, [this](uint64_t id, bool is_uni, uint64_t wsid, bool already_open) -> uint64_t {
          if (already_open) {
            return wt_sess.count(wsid) ? 0 : kWtSessGone;
          }
          if ((wsid & 3u) != 0 || (!is_uni && wsid == id)) {
            return kH3IdErr;
          }
          return (mux.streams.count(wsid) && mux.streams[wsid].hdrs_rx && mux.streams[wsid].kind
              != H3Stream::kWtConnect) ? kWtBufRejected : (wt_sess.count(wsid) ? 0 :
              uint64_t(-1));
        }, [this](uint64_t wsid, uint64_t id, bool u) {
          if (wt_vis) {
            wt_vis->OnServerStreamOpened(wt_sess[wsid]->session_id(), id, u);
          }
        }, [this](uint64_t wsid, uint64_t id, U8View c, bool f) {
          if (wt_vis) {
            wt_vis->OnServerStreamData(wt_sess[wsid]->session_id(), id, c, f);
          }
        }, [this](uint64_t id, H3Stream* st, U8View rem) {
          if (!st->buf.Append(rem, kMaxBodyBytes + kMaxHdrBytes)) {
            mux.Erase(id);
            WtStopReset(raw_quic, id, kH3ExcessLoad, false);
          } else {
            OnReqOrConn(id, st, st->fin_rx);
          }
        });
  }
  void OnReset(uint64_t sid, uint64_t err) override {
    if (conn_closed) {
      return;
    }
    if (mux.peer_ctrl_sid == sid) {
      Shutdown(int(kH3ClosedCrit), true);
    } else if (wt_sess.count(sid)) {
      TerminateWt(sid, int(err));
    } else {
      if (auto it = mux.streams.find(sid); it != mux.streams.end()) {
        if (it->second.kind == H3Stream::kWtData && it->second.opened && wt_vis &&
            wt_sess.count(it->second.wt_sid)) {
          wt_vis->OnServerStreamReset(wt_sess[it->second.wt_sid]->session_id(), sid, ToWtErr(err));
        }
        mux.Erase(sid);
      }
      if ((sid & 2u) == 0) {
        std::lock_guard<std::mutex> lk(srv_mu);
        srv_map.erase(sid);
      }
    }
  }
  void OnStop(uint64_t sid, uint64_t err) override {
    if (conn_closed) {
      return;
    }
    if (mux.loc_ctrl_open && sid == mux.loc_ctrl_sid) {
      return Shutdown(int(kH3ClosedCrit), true);
    }
    std::optional<uint64_t> csid;
    {
      std::lock_guard<std::mutex> lk(srv_mu);
      if (auto sit = srv_map.find(sid); sit != srv_map.end()) {
        csid = sit->second;
        EraseIf((sid & 2u) != 0, srv_map, sit);
      }
    }
    if (!csid && mux.streams.count(sid) && mux.streams[sid].kind == H3Stream::kWtData) {
      csid = mux.streams[sid].wt_sid;
    }
    if (csid && wt_vis && wt_sess.count(*csid)) {
      wt_vis->OnServerStreamStopSending(wt_sess[*csid]->session_id(), sid, ToWtErr(err));
    }
  }
  void OnDgram(U8View data) override {
    uint64_t csid = 0;
    U8View pay;
    if (!conn_closed && DecodeH3Dgram(data, &csid, &pay) && (csid & 3u) == 0 && wt_vis &&
        wt_sess.count(csid)) {
      wt_vis->OnServerDatagramReceived(wt_sess[csid]->session_id(), pay);
    }
  }
};

}  // namespace

WebTransportClientEngine::WebTransportClientEngine(std::shared_ptr<IMoqQuicEngine> inner_quic)
    : WebTransportClientEngine(std::move(inner_quic), "", "/moq", {"moqt-17"}) {}
WebTransportClientEngine::WebTransportClientEngine(std::shared_ptr<IMoqQuicEngine> inner_quic,
                                                   std::string authority, std::string path,
                                                   std::vector<std::string> available_protocols)
    : q_(inner_quic),
      s_(std::make_unique<WtClientImpl>(std::move(inner_quic), std::move(authority),
                                        std::move(path), std::move(available_protocols))) {}
Http3ServerConnection::Http3ServerConnection(std::shared_ptr<QuicServerSessionHandle> raw_quic,
                                             IQuicServerVisitor* wt_visitor,
                                             std::vector<std::string> supported_wt_protocols,
                                             Http3RequestHandler http_handler, uint64_t,
                                             TaskQueueBoost* network_queue)
    : s_(std::make_shared<SrvConnImpl>(std::move(raw_quic), wt_visitor,
                                       std::move(supported_wt_protocols), std::move(http_handler),
                                       network_queue)) {}

}  // namespace rtc
