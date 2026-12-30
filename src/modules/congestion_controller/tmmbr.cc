#include "modules/congestion_controller/tmmbr.h"

#include <algorithm>
#include <limits>

namespace rtc {

void Tmmbr::OnPacket(uint32_t owner, Timestamp now) {
  auto it = owners_.find(owner);
  if (it != owners_.end())
    it->second.seen = now;
}

// 提高上限前留出对端重新申报的时间。相同开销只需暂存最严格的限制。
void Tmmbr::Hold(const Limit& limit, Timestamp until) {
  auto [it, inserted] = pending_release_.try_emplace(limit.item.overhead, limit);
  if (!inserted && limit.item.bitrate_bps < it->second.item.bitrate_bps)
    it->second = limit;
  it->second.seen = until;
}

void Tmmbr::NotificationSent(Timestamp now, TimeDelta wait) {
  deferred_ = false;
  for (auto& [overhead, limit] : pending_release_)
    limit.seen = std::max(limit.seen, now + rtt_ * 2 + wait);
}

bool Tmmbr::Expire(Timestamp now) {
  if (deferred_)
    return false;
  auto count = pending_release_.size();
  for (auto it = pending_release_.begin(); it != pending_release_.end();) {
    if (now >= it->second.seen)
      it = pending_release_.erase(it);
    else
      ++it;
  }
  return count != pending_release_.size();
}

std::optional<RtcpTmmb> Tmmbr::Update(uint32_t local, Timestamp now, TimeDelta rtt,
                                      const ParsedCompoundRtcp& rtcp, TimeDelta timeout,
                                      TimeDelta wait) {
  if (owners_.empty() && rtcp.tmmb.empty())
    return {};
  rtcp.ForEachSource([&](uint32_t ssrc, bool) { OnPacket(ssrc, now); });

  // 放宽上限必须等到通知发出，并为其他所有者留出再次申报的时间。
  rtt_ = rtt;
  Timestamp until = now + rtt * 2 + wait;
  bool notify = false;
  for (const auto& request : rtcp.tmmb) {
    if (request.notification)
      continue;
    for (auto item : request.items) {
      if (item.ssrc != local)
        continue;
      notify = true;
      item.ssrc = request.sender_ssrc;
      auto [it, added] = owners_.try_emplace(item.ssrc, Limit{item, now});
      if (!added) {
        auto& old = it->second;
        if (old.item.bitrate_bps < item.bitrate_bps || old.item.overhead > item.overhead)
          Hold(old, until);
        old.item = item;
      }
    }
  }
  for (auto it = owners_.begin(); it != owners_.end();) {
    if (now - it->second.seen >= std::max(TimeDelta::Seconds(25), timeout) ||
        std::find(rtcp.bye_sources.begin(), rtcp.bye_sources.end(), it->first) !=
            rtcp.bye_sources.end()) {
      Hold(it->second, until);
      it = owners_.erase(it);
      notify = true;
    } else
      ++it;
  }
  if (!notify)
    return {};

  // 每条边给出净码率 r - h*x，x 为每秒包数的八倍。
  // 限制必须在非负可行区内有一段位于全部其他边下方，才属于边界。
  RtcpTmmb reply{local, true, {}};
  for (const auto& [owner, limit] : owners_) {
    const auto& t = limit.item;
    long double r = t.bitrate_bps;
    long double lo = 0,
                hi = t.overhead ? r / t.overhead : std::numeric_limits<long double>::infinity();
    bool minimal = true;
    for (const auto& [other, candidate] : owners_) {
      if (owner == other)
        continue;
      const auto& c = candidate.item;
      int dh = t.overhead - c.overhead;
      if (dh > 0)
        lo = std::max(lo, (r - c.bitrate_bps) / dh);
      else if (dh < 0)
        hi = std::min(hi, (r - c.bitrate_bps) / dh);
      else if (t.bitrate_bps > c.bitrate_bps || (t.bitrate_bps == c.bitrate_bps && owner > other))
        minimal = false;
      if (r == 0 && !c.bitrate_bps && dh < 0)
        minimal = false;
    }
    if (minimal && (lo < hi || !t.bitrate_bps))
      reply.items.push_back(t);
  }
  std::sort(reply.items.begin(), reply.items.end(),
            [](auto a, auto b) { return a.overhead < b.overhead; });
  for (auto it = owners_.begin(); it != owners_.end();) {
    if (std::none_of(reply.items.begin(), reply.items.end(),
                     [&](auto t) { return t.ssrc == it->first; }))
      it = owners_.erase(it);
    else
      ++it;
  }
  return reply;
}

DataRate Tmmbr::PayloadRate(int packets_per_second) const {
  DataRate rate = DataRate::Infinity();
  auto apply = [&](const auto& limits) {
    for (const auto& entry : limits) {
      const auto& t = entry.second.item;
      uint64_t headers = uint64_t(packets_per_second) * t.overhead * 8;
      uint64_t payload = t.bitrate_bps - std::min(t.bitrate_bps, headers);
      if (payload < INT64_MAX)
        rate = std::min(rate, DataRate::BitsPerSec(payload));
    }
  };
  apply(owners_);
  apply(pending_release_);
  return rate;
}

bool Tmmbr::Admit(Timestamp now, size_t payload_bytes) {
  if (owners_.empty() && pending_release_.empty())
    return true;
  double elapsed = last_send_.IsFinite() ? std::max<int64_t>(0, (now - last_send_).us()) / 1e6 : 0;
  last_send_ = now;
  bool admit = true;
  auto replenish = [&](auto& limits) {
    for (auto& entry : limits) {
      auto& bound = entry.second;
      double rate = bound.item.bitrate_bps;
      bound.debt = std::max(-rate * .05, bound.debt - elapsed * rate);
      if (!rate || bound.debt > 0)
        admit = false;
    }
  };
  replenish(owners_);
  replenish(pending_release_);
  if (admit) {
    auto charge = [&](auto& limits) {
      for (auto& entry : limits)
        entry.second.debt += 8 * (payload_bytes + entry.second.item.overhead);
    };
    charge(owners_);
    charge(pending_release_);
  }
  return admit;
}
}  // 命名空间 rtc
