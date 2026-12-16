#!/usr/bin/env python3
"""NOC MTR trace analyzer.

Implements "MTR Trace Analysis: NOC Reference". For each single-pass ICMP MTR
report it decides:

  * the issue: first / mid / last hop loss, latency issue, routing loop,
    routing blackhole, or none (a routing loop is 2-4 addresses repeating in
    order: 3+ times is real, 2 times followed only by silence is likely real;
    silent ??? rows inside the cycle don't break it);
  * whether loss is real or cosmetic (cosmetic loss is labelled "No Issues");
    loss above 1% is real whatever the probe count (NOCC revision, v10);
    first, mid and last hop loss that reaches the destination is real
    regardless of latency (NOCC rule: faulty fiber or interfaces drop packets
    without queuing them, so StDev / Best / Avg / Wrst stay flat);
  * the loss cause, read from latency: congestion (queues fill, then drop),
    no queuing (likely faulty fiber / interface), or unclear;
  * a combined findings line when real loss and a latency issue occur
    together (e.g. "Mid Hop Loss ... + Latency Issue ...");
  * the responsible hop, the network (ASN + organisation) that owns it, and an
    escalation email address (NOC / technical contact first; the abuse
    mailbox, meant for spam and security reports, only as a last resort);
  * whether the start hop sits on an Akamai interconnect (Akamai -> other
    network, or the reverse), so Akamai's network / peering team can be
    involved as well;
  * geographic detours (path-length latency): the source and destination
    cities are read from router hostnames near each end of the trace
    (e.g. "sin01", "ldn-london", "londen12") and the expected RTT is
    distance / 100 km x 2.0 + 5 ms. When no city can be read, the report
    says the detour check was not possible instead of guessing. A detour
    that ends on Akamai's network also names the hand-off hops and asks for
    Akamai's peering team, since Akamai's own route announcements may
    decide the path;
  * a ping command to confirm the end-to-end symptom before escalating,
    for findings from short (<= 20 probe) traces or "likely" verdicts;
  * a plain-English justification for the label.

Input formats: .xlsx/.xls, .csv, .json, .jsonl, .txt.

Usage:
    python mtr_analyzer.py --input traces.xlsx --sheet "Packet Loss" --output report.csv
    python mtr_analyzer.py --input trace.txt --output report.csv --json report.json
    python mtr_analyzer.py --input trace.txt --no-lookup      # offline, no ISP/email lookups

Network lookups (ASN, organisation, email) use public, keyless services:
RIPEstat (IP -> ASN, AS name), PeeringDB (NOC email), RDAP via rdap.org and
the `whois` command (NOC / technical role, then abuse). Set PEERINGDB_API_KEY
to see contacts PeeringDB only shows to logged-in users.
"""

import argparse
import csv
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# --------------------------------------------------------------------------
# Thresholds (NOC reference, "Default thresholds"). Calibrate against
# NOC-labelled traces.
# --------------------------------------------------------------------------
# ASNs of Akamai's own networks: a silent destination inside one of these is
# not treated as an origin behind a firewall.
AKAMAI_ASNS = {20940, 16625, 12222, 34164, 35994}

THRESHOLDS = {
    # Real-loss threshold (NOCC revision): persistent loss ABOVE this
    # percentage (and at least 1 lost probe) is real, whatever the number of
    # probes sent. Exactly 1% is not real.
    "real_loss_above_pct": 1.0,
    "low_snt_max": 20,             # <= this many probes: suggest a ping
    # Reverse-path caveat: real loss/latency starting within this many
    # hops (by hop number, silent rows included) of the destination carries it
    "last_mile_hops": 3,
    # Below this many lost probes at the start hop, the loss cause is reported
    # as unknown instead of a physical (fiber / interface) fault. The verdict
    # is not affected.
    "min_lost_for_cause": 3,
    # StDev limits: max(absolute ms, fraction of Avg)
    "stable_stdev_ms": 2.0,
    "stable_stdev_frac": 0.05,
    "high_stdev_ms": 5.0,
    "high_stdev_frac": 0.10,
    # Latency issue threshold: max(ms, fraction of previous clean hop's Avg)
    "latency_ms": 10.0,
    "latency_frac": 0.20,
    "min_replies_latency": 3,      # ignore latency stats below this many replies
    "thin_evidence_replies": 5,    # start hop / destination below this -> -1 confidence
    "congestion_wb_factor": 3.0,   # (Wrst-Best) at start >= 3x clean hop's
    "congestion_best_tol_ms": 5.0, # Best shift above this is reported as added distance
    # Congestion jitter: absolute StDev limit (queuing jitter doesn't grow with
    # distance), required at the start hop, the destination, and at least this
    # share of the hops in between (each hop's probes are sampled separately).
    "congestion_jitter_ms": 5.0,
    "congestion_later_share": 0.5,
    "steady_avg_best_ms": 2.0,     # (Avg-Best) <= 2 ms counts as steady
    "uniform_loss_spread_pct": 5.0,  # "nearly identical" loss across later hops
    "icmp_filter_loss_pct": 50.0,  # >= this with steady latency -> ICMP filtering
    "noise_floor_ms": 1.0,
    "path_margin_frac": 0.10,      # path-length "real" needs Best this far over the limit
    "handoff_jump_ms": 50.0,       # RTT jump at a network handoff worth a note
    "path_best_share": 0.5,        # Best rise >= 50% of Avg rise -> path length
    "loop_min_repeats": 2,         # 2 repeats -> likely real (human review)
    "loop_real_repeats": 3,        # 3+ repeats -> real
    # Lowest probe count whose confidence ceiling is medium (reference: 50).
    "medium_ceiling_min_snt": 25,
    # Human review only for verdicts that would lead to an escalation; traces
    # labelled "No Issues" are closed without review.
    "review_no_issues": False,
    # TCP trace suggested for verdicts inferred from ICMP alone.
    "tcp_port": 443,
    "tcp_probes": 100,
    # Path-length latency is flagged when Best exceeds the RTT the geography
    # allows. Priority: "expected_rtt_ms" input column, then --path-rtt-limit,
    # then the RTT derived from city codes in hostnames near each end.
    "path_length_flag_best_ms": None,
    # Expected RTT from geography: distance_km / 100 x factor + overhead
    # (light in fibre: ~1 ms RTT per 100 km; factor = real cable routes vs.
    # straight line; overhead = routers and access links).
    "geo_detour_factor": 2.0,
    "geo_overhead_ms": 5.0,
    # A hop's city stands for the source only if its Best is within this many
    # ms (~500 km of fibre); for the destination, within this many ms of the
    # destination's Best.
    "geo_end_ms": 5.0,
    # Ping suggested to confirm problem findings from short traces or
    # "likely" verdicts (NOCC process: ping confirms, MTR localises).
    "ping_count": 100,
}

T = THRESHOLDS

LABELS = {
    "first_hop_loss": "First Hop Loss",
    "mid_hop_loss": "Mid Hop Loss",
    "last_hop_loss": "Last Hop Loss",
    "destination_not_reached": "Destination Not Reached",
    "blackhole_suspected": "Routing Blackhole (suspected)",
    "latency_only": "Latency Issue",
    "routing_loop": "Routing Loop",
    "routing_blackhole": "Routing Blackhole",
    "blackhole_or_icmp_blocking": "Routing Blackhole or ICMP Blocking",
    "none": "No Issues",
}
LOSS_TYPES = ("first_hop_loss", "mid_hop_loss", "last_hop_loss")

# Akamai / Linode / Prolexic ASNs (verified against RIPEstat AS holders).
# A network whose name contains "Akamai" also counts. Extend with --own-asns.
# Provider names that router hostnames use for an interface facing that network
# (e.g. "ae0.tata-maa.netarch.akamai.com"): keyword -> (name, ASNs)
TRANSIT_HINTS = {
    "tata": ("Tata Communications", (6453, 4755)),
    "ntt": ("NTT", (2914,)),
    "telia": ("Telia", (1299,)),
    "cogent": ("Cogent", (174,)),
    "lumen": ("Lumen / Level 3", (3356,)),
    "level3": ("Lumen / Level 3", (3356,)),
    "gtt": ("GTT", (3257,)),
    "zayo": ("Zayo", (6461,)),
    "sparkle": ("Telecom Italia Sparkle", (6762,)),
    "pccw": ("PCCW Global", (3491,)),
    "airtel": ("Bharti Airtel", (9498,)),
    "telstra": ("Telstra", (1221, 4637)),
}


def transit_hint(hostname):
  """(keyword, name, asns) when a hop hostname names a transit provider."""
  if not hostname or _valid_ip(hostname):
    return None
  labels = hostname.lower().rstrip(".").split(".")
  labels = labels[:-3] if len(labels) >= 3 and labels[-2] in _SLD else labels[:-2]
  for tok in re.split(r"[.\-_\d]+", ".".join(labels)):
    if tok in TRANSIT_HINTS:
      return (tok,) + TRANSIT_HINTS[tok]
  return None


OWN_ASNS = {
    12222, 16625, 18680, 18717, 20189, 20940, 21342, 21357, 21399, 23454,
    23455, 24319, 31107, 31108, 31109, 31110, 31377, 32787, 33047, 33905,
    34164, 35993, 35994, 36183, 39836, 43639, 49249, 49846, 55409, 55770,
    63949, 200005, 213120, 393560,
}
OWN_NAME = "Akamai"

IP_CANDIDATE_RE = re.compile(r"[0-9A-Fa-f:.]{3,}")

# --------------------------------------------------------------------------
# City codes used in router hostnames (IATA / metro codes, full names, NTT
# 6-letter codes) -> (city, latitude, longitude). Codes that are also common
# non-city hostname words ("tor" = top-of-rack, "icn" = an Akamai network
# role, "man", "can", "las", "san", ...) are deliberately left out.
# --------------------------------------------------------------------------
_CITIES = {
    "London": (51.51, -0.13, "lon ldn lhr london londen lnd slou slough"),
    "Amsterdam": (52.37, 4.90, "ams adm amsterdam amstnl"),
    "Frankfurt": (50.11, 8.68, "fra fnm ffm fkt frankfurt frnkge"),
    "Paris": (48.86, 2.35, "par prs cdg paris parsfr"),
    "Brussels": (50.85, 4.35, "bru brussels"),
    "Dublin": (53.35, -6.26, "dub dublin"),
    "Manchester": (53.48, -2.24, "manchester"),
    "Madrid": (40.42, -3.70, "mad madrid"),
    "Barcelona": (41.39, 2.17, "bcn barcelona"),
    "Seville": (37.39, -5.98, "svq seville sevilla"),
    "Lisbon": (38.72, -9.14, "lis lisbon"),
    "Milan": (45.46, 9.19, "mil mxp milan milano"),
    "Rome": (41.90, 12.50, "rom rome"),
    "Marseille": (43.30, 5.37, "mrs marseille"),
    "Zurich": (47.38, 8.54, "zrh zurich"),
    "Vienna": (48.21, 16.37, "vie vienna wien"),
    "Prague": (50.08, 14.44, "prg prag prague"),
    "Warsaw": (52.23, 21.01, "waw warsaw"),
    "Budapest": (47.50, 19.04, "bud budapest"),
    "Bucharest": (44.43, 26.10, "buh otp bucharest"),
    "Sofia": (42.70, 23.32, "sof sofia"),
    "Athens": (37.98, 23.73, "ath athens"),
    "Istanbul": (41.01, 28.98, "ist istanbul"),
    "Munich": (48.14, 11.58, "muc munich"),
    "Berlin": (52.52, 13.40, "ber berlin"),
    "Hamburg": (53.55, 9.99, "hbg hamburg"),
    "Dusseldorf": (51.23, 6.78, "dus dusseldorf"),
    "Copenhagen": (55.68, 12.57, "cph kbn copenhagen"),
    "Stockholm": (59.33, 18.07, "sto sth stockholm"),
    "Oslo": (59.91, 10.75, "osl oslo"),
    "Helsinki": (60.17, 24.94, "hel helsinki"),
    "Moscow": (55.76, 37.62, "mow svo moscow"),
    "Kyiv": (50.45, 30.52, "kbp kiev kyiv"),
    "Tel Aviv": (32.09, 34.78, "tlv telaviv"),
    "Dubai": (25.20, 55.27, "dxb dubai"),
    "Fujairah": (25.12, 56.33, "fjr fujairah"),
    "Cairo": (30.04, 31.24, "cai cairo"),
    "Johannesburg": (-26.20, 28.05, "jnb johannesburg"),
    "Cape Town": (-33.92, 18.42, "cpt capetown"),
    "Nairobi": (-1.29, 36.82, "nbo nairobi"),
    "Lagos": (6.52, 3.38, "lagos"),
    "Mumbai": (19.08, 72.88, "bom mumbai bombay"),
    "Delhi": (28.61, 77.21, "del delhi newdelhi"),
    "Chennai": (13.08, 80.27, "maa chennai"),
    "Bangalore": (12.97, 77.59, "blr bgl bangalore bengaluru"),
    "Hyderabad": (17.39, 78.49, "hyd hyderabad"),
    "Kolkata": (22.57, 88.36, "ccu kolkata"),
    "Pune": (18.52, 73.86, "pnq pune"),
    "Singapore": (1.35, 103.82, "sin sng sgp singapore sngpsi"),
    "Kuala Lumpur": (3.14, 101.69, "kul kualalumpur kslrml"),
    "Cyberjaya": (2.92, 101.65, "cyberjaya"),
    "Jakarta": (-6.21, 106.85, "cgk jkt jakarta"),
    "Bangkok": (13.76, 100.50, "bkk bangkok bngkkt"),
    "Manila": (14.60, 120.98, "mnl manila"),
    "Ho Chi Minh City": (10.82, 106.63, "sgn hcm hochiminh"),
    "Hanoi": (21.03, 105.85, "han hanoi"),
    "Hong Kong": (22.32, 114.17, "hkg hongkong chwahk"),
    "Taipei": (25.03, 121.57, "tpe taipei"),
    "Seoul": (37.57, 126.98, "sel seoul"),
    "Tokyo": (35.68, 139.69, "tyo nrt hnd tokyo tokyjp"),
    "Osaka": (34.69, 135.50, "osa kix osaka osakjp"),
    "Beijing": (39.90, 116.41, "pek bjs beijing"),
    "Shanghai": (31.23, 121.47, "sha pvg shanghai"),
    "Guangzhou": (23.13, 113.26, "guangzhou"),
    "Sydney": (-33.87, 151.21, "syd sydney"),
    "Melbourne": (-37.81, 144.96, "mel melbourne"),
    "Brisbane": (-27.47, 153.03, "bne brisbane"),
    "Perth": (-31.95, 115.86, "perth"),
    "Adelaide": (-34.93, 138.60, "adl adelaide"),
    "Auckland": (-36.85, 174.76, "akl auckland"),
    "New York": (40.71, -74.01, "nyc jfk ewr lga nyk newyork nwrknj"),
    "Ashburn": (39.04, -77.49, "iad ash ashburn asbnva"),
    "Washington": (38.91, -77.04, "dca wdc washington"),
    "Philadelphia": (39.95, -75.17, "phl philadelphia"),
    "Boston": (42.36, -71.06, "bos boston"),
    "Atlanta": (33.75, -84.39, "atl atlanta"),
    "Miami": (25.76, -80.19, "mia miami"),
    "Tampa": (27.95, -82.46, "tpa tampa"),
    "Charlotte": (35.23, -80.84, "clt charlotte"),
    "Chicago": (41.88, -87.63, "chi ord chicago chcgil"),
    "Minneapolis": (44.98, -93.27, "msp minneapolis"),
    "Kansas City": (39.10, -94.58, "mci kansascity"),
    "Denver": (39.74, -104.99, "den denver"),
    "Dallas": (32.78, -96.80, "dfw dal dls dallas dllstx"),
    "Houston": (29.76, -95.37, "hou iah houston"),
    "Austin": (30.27, -97.74, "austin"),
    "Phoenix": (33.45, -112.07, "phx phoenix"),
    "Salt Lake City": (40.76, -111.89, "slc saltlake"),
    "Seattle": (47.61, -122.33, "sea seattle sttlwa"),
    "Portland": (45.52, -122.68, "pdx portland"),
    "San Jose": (37.34, -121.89, "sjc sanjose snjsca"),
    "San Francisco": (37.77, -122.42, "sfo sanfrancisco"),
    "Oakland": (37.80, -122.27, "oak oakland"),
    "Los Angeles": (34.05, -118.24, "lax losangeles lsanca"),
    "Toronto": (43.65, -79.38, "yyz toronto"),
    "Montreal": (45.50, -73.57, "yul montreal"),
    "Vancouver": (49.28, -123.12, "yvr vancouver"),
    "Mexico City": (19.43, -99.13, "mex mexicocity"),
    "Queretaro": (20.59, -100.39, "qro queretaro"),
    "Sao Paulo": (-23.55, -46.63, "gru sao saopaulo"),
    "Rio de Janeiro": (-22.91, -43.17, "gig rio riodejaneiro"),
    "Fortaleza": (-3.73, -38.53, "fortaleza"),
    "Santiago": (-33.45, -70.67, "scl santiago"),
    "Buenos Aires": (-34.60, -58.38, "eze buenosaires"),
    "Bogota": (4.71, -74.07, "bog bogota"),
    "Lima": (-12.05, -77.04, "lim lima"),
}
CITY_CODES = {code: (city, lat, lon)
              for city, (lat, lon, codes) in _CITIES.items()
              for code in codes.split()}
# Second-level labels before a country TLD (".co.uk", ".com.au", ".ne.jp")
_SLD = {"co", "com", "net", "ne", "or", "org", "ac", "gov", "edu"}


def hostname_city(hostname):
  """City named in a router hostname, or None.

  The registered domain (e.g. "telstra.net", "virginmedia.co.uk") is
  ignored. Full city names ("london") and codes followed by digits ("sin01",
  "lon4", "londen12") are preferred over bare 3-letter codes ("ldn").
  """
  if not hostname or _valid_ip(hostname):
    return None
  labels = hostname.lower().rstrip(".").split(".")
  if len(labels) >= 3 and labels[-2] in _SLD:
    labels = labels[:-3]
  elif len(labels) >= 2:
    labels = labels[:-2]
  weak = None
  for tok in re.split(r"[.\-_]", ".".join(labels)):
    name = re.sub(r"\d+[a-z]?$", "", tok)
    if len(name) > 3 and name in CITY_CODES and len(tok) - len(name) <= 3:
      return CITY_CODES[name]
    m = re.fullmatch(r"([a-z]{3}|[a-z]{6})(\d+[a-z]?)?", tok)
    if m and m.group(1) in CITY_CODES:
      if m.group(2):
        return CITY_CODES[m.group(1)]
      weak = weak or CITY_CODES[m.group(1)]
  return weak


def distance_km(a, b):
  """Great-circle distance between two (city, lat, lon) tuples."""
  la1, lo1, la2, lo2 = (math.radians(x) for x in (a[1], a[2], b[1], b[2]))
  h = (math.sin((la2 - la1) / 2) ** 2
       + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2)
  return 6371.0 * 2 * math.asin(math.sqrt(h))


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def _valid_ip(text):
  text = text.strip("()[],")
  try:
    return str(ipaddress.ip_address(text))
  except ValueError:
    return None


def is_public_ip(ip):
  if not ip:
    return False
  try:
    return ipaddress.ip_address(ip).is_global
  except ValueError:
    return False


def loss_threshold(snt):
  return T["real_loss_above_pct"], 1


def lost_probes(loss_pct, snt):
  return int(round(snt * loss_pct / 100.0))


def is_real_loss_level(loss_pct, snt):
  pct_min, min_lost = loss_threshold(snt)
  return loss_pct > pct_min + 1e-9 and lost_probes(loss_pct, snt) >= min_lost


def threshold_text(snt):
  pct_min, min_lost = loss_threshold(snt)
  return f"above {pct_min:g}% loss, whatever the probe count ({snt} probes sent)"


def stable_limit(avg):
  # Reference: <= 2 ms or 5% of Avg. Capped just below the 5 ms jitter limit so
  # a hop can never count as both "steady" and "jittery" on long paths.
  return min(max(T["stable_stdev_ms"], T["stable_stdev_frac"] * max(avg, 0)),
             T["congestion_jitter_ms"] - 0.01)


def high_limit(avg):
  return max(T["high_stdev_ms"], T["high_stdev_frac"] * max(avg, 0))


def has_stats(h):
  return (h["replies"] >= T["min_replies_latency"]
          and all(h.get(k) is not None for k in ("avg", "best", "wrst", "stdev")))


def few_replies(h):
  """True when a hop's latency is unusable because it has too few replies
  (otherwise the trace simply lacks Best / Wrst / StDev figures)."""
  return h["replies"] < T["min_replies_latency"]


def jitter_carries(start, later, dest):
  """Does high jitter persist after the start hop?

  Returns (ok, hops_with_jitter, hops_checked) over the hops after the start
  hop that have usable latency stats.
  """
  lim = T["congestion_jitter_ms"]
  after = [h for h in later if h is not start and has_stats(h)]
  if not after:
    return True, 0, 0
  high = [h for h in after if h["stdev"] >= lim]
  dest_ok = dest is start or not has_stats(dest) or dest["stdev"] >= lim
  ok = dest_ok and len(high) >= T["congestion_later_share"] * len(after)
  return ok, len(high), len(after)


def slow_reply_jitter(h, after):
  """High jitter at h that a later hop doesn't share: the router's own slow
  replies to probes, not queuing (same rule as the cosmetic notes)."""
  return (has_stats(h) and h["stdev"] >= T["congestion_jitter_ms"]
          and any(has_stats(x) and x["stdev"] <= stable_limit(x["avg"])
                  for x in after))


def best_step_persists(stats, i):
  """Hop stats[i] steps Best up from the hop before it, and later hops stay at
  that level: the delay is real, not just slow replies at that router (slow
  replies inflate Avg / Wrst / StDev, not Best)."""
  prev = stats[i - 1]["best"] if i else 0.0
  floor = min(x["best"] for x in stats[i:])
  return (stats[i]["best"] - prev >= T["latency_ms"]
          and floor - prev >= T["latency_ms"])


def wilson_width(loss_pct, n, z=1.96):
  """Width of the 95% Wilson score interval for an observed loss rate."""
  if not n:
    return 1.0
  p = loss_pct / 100.0
  denom = 1 + z * z / n
  half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
  return 2 * half


# Score bands per confidence level. The position inside the band blends two
# things equally: how precisely the probe count pins down the loss rate
# (measurement precision) and how clearly the trace matches the rule that
# produced the verdict (evidence clarity).
SCORE_BANDS = {"high": (80, 100), "medium": (55, 79), "low": (20, 54)}


def clip01(x):
  return min(1.0, max(0.0, x))


def measurement_precision(loss_pct, n):
  return clip01(1.0 - wilson_width(loss_pct, n) / 0.5)


def confidence_score(level, loss_pct, n, clarity=0.5):
  lo, hi = SCORE_BANDS[level]
  pos = 0.5 * measurement_precision(loss_pct, n) + 0.5 * clip01(clarity)
  return int(round(lo + (hi - lo) * pos))


def quietness(h):
  """0..1: how clearly a hop's replies show no queuing (1 = perfectly flat)."""
  if not has_stats(h):
    return 0.0
  sd = 1.0 - h["stdev"] / stable_limit(h["avg"])
  gap = 1.0 - (h["avg"] - h["best"]) / max(T["steady_avg_best_ms"], 0.05 * h["avg"])
  return clip01(0.5 * clip01(sd) + 0.5 * clip01(gap))


def confidence_ceiling(snt):
  # NOC reference: 10/20 probes low, 50 medium, 100 high. NOC choice: 25-49
  # probes (not covered by the reference) are treated as medium.
  if snt >= 100:
    return "high"
  if snt >= T["medium_ceiling_min_snt"]:
    return "medium"
  return "low"


def lower(conf, steps=1):
  order = ["low", "medium", "high"]
  return order[max(0, order.index(conf) - steps)]


def fmt(x):
  return "n/a" if x is None else f"{x:g}"


def hop_ref(h):
  return f"hop {h['hop']} ({h['ip'] or h.get('hostname') or '???'})"


# --------------------------------------------------------------------------
# Network lookups: ASN, organisation, escalation email
# --------------------------------------------------------------------------
class NetworkLookup:
  """ASN, organisation and escalation email for an IP.

  Order of sources (each falls back to the next):
    ASN:   ASN in the trace (mtr -z) -> RIPEstat -> Team Cymru whois (port 43)
    Name:  RIPEstat AS overview -> Team Cymru whois -> RDAP registrant
    Email: PeeringDB: the ISP NOC first (role NOC, or a contact named /
           addressed as NOC under any role, e.g. Technical "IP NOC"), then
           the other PeeringDB contacts (Technical, Maintenance, Public,
           Policy, Sales, Abuse; peering desks last within a role) ->
           RDAP NOC / technical (IP, then ASN) ->
           the `whois` command; only if none has one, the abuse mailbox
           (spam / security reports, not link faults) from the same sources
  """
  RIPESTAT = "https://stat.ripe.net/data/{}/data.json?resource={}&sourceapp=noc-mtr-analyzer"
  RDAP = "https://rdap.org/{}/{}"
  PDB_NET = "https://www.peeringdb.com/api/net?asn={}"
  PDB_POC = "https://www.peeringdb.com/api/poc?net_id={}"
  POC_ROLES = ["NOC", "Technical", "Maintenance", "Public", "Policy", "Sales",
               "Abuse"]
  _NOC_NAME_RE = re.compile(r"(?i)(?:\bnoc\b|^noc|noc@|ipnoc|network\s+operations)")
  FAULT_ROLES = ("noc", "technical")
  EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")

  def __init__(self, enabled=True, timeout=10, peeringdb_key=None):
    self.enabled = enabled
    self.timeout = timeout
    self.peeringdb_key = peeringdb_key
    self._cache = {}
    self.completed = {}
    self.errors = []
    self.geo_failed = False
    self._dead_hosts = set()

  def _get(self, url, headers=None):
    if url in self._cache:
      return self._cache[url]
    data = None
    host = urllib.parse.urlsplit(url).netloc
    # RIPEstat and the geolocation fallbacks fail fast; PeeringDB and RDAP (the
    # escalation contacts) keep the full timeout and are never skipped.
    fast = host in self.FAST_FAIL_HOSTS
    timeout = min(self.timeout, 6) if fast else self.timeout
    if host in self._dead_hosts:    # it already timed out this run: don't wait again
      self._cache[url] = None
      return None
    hdrs = {
        "User-Agent": "noc-mtr-analyzer/2.0",
        "Accept": "application/json, application/rdap+json",
    }
    hdrs.update(headers or {})
    for attempt in range(3):
      try:
        req = urllib.request.Request(url, headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
          data = json.loads(resp.read().decode("utf-8", "replace"))
        break
      except urllib.error.HTTPError as exc:
        if exc.code == 429 and attempt < 2:   # rate limited: wait and retry
          wait = exc.headers.get("Retry-After", "")
          time.sleep(min(30, int(wait)) if wait.isdigit() else 5 * (attempt + 1))
          continue
        if exc.code >= 500 and attempt < 2:   # server trouble: retry
          time.sleep(2 * (attempt + 1))
          continue
        if exc.code != 404:
          self.errors.append(f"{url}: {exc}")
        break
      except Exception as exc:  # network errors must never stop the analysis
        if attempt < 1:                       # timeout / reset: retry once
          time.sleep(2)
          continue
        self.errors.append(f"{url}: {exc}")
        if fast:
          self._dead_hosts.add(host)
        break
    self._cache[url] = data
    return data

  # ---------------------------------------------------------------- whois
  def _cymru(self, ip):
    """Team Cymru whois: (asn, as_name) for an IP."""
    key = ("cymru", ip)
    if key in self._cache:
      return self._cache[key]
    out = (None, None)
    try:
      with socket.create_connection(("whois.cymru.com", 43), self.timeout) as s:
        s.sendall(f" -v {ip}\r\n".encode())
        s.settimeout(self.timeout)
        buf = b""
        while True:
          chunk = s.recv(4096)
          if not chunk:
            break
          buf += chunk
      for line in buf.decode("utf-8", "replace").splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 7 and parts[0].isdigit():
          out = (int(parts[0]), parts[6])
          break
    except Exception as exc:
      self.errors.append(f"whois.cymru.com {ip}: {exc}")
    self._cache[key] = out
    return out

  def _whois_cli(self, ip):
    """(fault_email, fault_src, abuse_email, abuse_src) from the system
    `whois` command, if installed. The fault contact is the NOC / technical
    role (tech-c) of the address block, never the abuse mailbox."""
    key = ("whois", ip)
    if key in self._cache:
      return self._cache[key]
    out = (None, None, None, None)
    if shutil.which("whois"):
      try:
        text = subprocess.run(["whois", ip], capture_output=True, text=True,
                              timeout=self.timeout * 2).stdout
        out = self._parse_whois(text)
      except Exception as exc:
        self.errors.append(f"whois {ip}: {exc}")
    self._cache[key] = out
    return out

  @classmethod
  def _parse_whois(cls, text):
    blocks = []
    for chunk in re.split(r"\n\s*\n", text):
      fields = []
      for line in chunk.splitlines():
        m = re.match(r"\s*([A-Za-z][\w-]*)\s*:\s*(.*\S)?\s*$", line)
        if m and not line.lstrip().startswith(("%", "#")):
          fields.append((m.group(1).lower(), (m.group(2) or "").strip()))
      if fields:
        blocks.append(fields)

    def vals(block, k):
      return [v for kk, v in block if kk == k and v]

    def email_of(block):
      for k in ("e-mail", "email"):
        for v in vals(block, k):
          m = cls.EMAIL_RE.search(v)
          if m and not cls._registry_email(m.group(0)):
            return m.group(0)
      return None

    fault = fault_src = abuse = abuse_src = None
    # RPSL registries (APNIC, RIPE, AFRINIC, LACNIC): the block's tech-c role
    tech = {h for b in blocks if vals(b, "netname") or vals(b, "inetnum")
            or vals(b, "inet6num") or vals(b, "aut-num") for h in vals(b, "tech-c")}
    roles = [b for b in blocks if vals(b, "nic-hdl")]
    noc_named = [b for b in roles
                 if any("noc" in v.lower() for v in vals(b, "role") + vals(b, "person"))]
    tech_roles = [b for b in roles if set(vals(b, "nic-hdl")) & tech]
    for b, src in ([(b, "NOC role") for b in noc_named]
                   + [(b, "technical contact") for b in tech_roles]):
      e = email_of(b)
      if e and "abuse" not in e.lower():
        fault, fault_src = e, f"whois {src}"
        break
    # ARIN style
    if not fault:
      for k, src in (("orgnocemail", "NOC contact"), ("orgtechemail", "technical contact")):
        for e in re.findall(rf"(?im)^\s*{k}\s*:\s*(\S+@\S+)", text):
          if not cls._registry_email(e):
            fault, fault_src = e, f"whois {src}"
            break
        if fault:
          break
    found = re.findall(
        r"(?im)^\s*(?:abuse-mailbox|orgabuseemail|abuse[\w -]*e-?mail)\s*:\s*(\S+@\S+)"
        r"|^%\s*abuse contact for .* is '([^']+@[^']+)'", text)
    m = [e.strip() for pair in found for e in pair
         if e and not cls._registry_email(e.strip())]
    if m:
      abuse, abuse_src = m[0], "whois abuse contact"
    return fault, fault_src, abuse, abuse_src

  @staticmethod
  def _registry_email(email):
    """Placeholder addresses of the registries themselves (e.g. ARIN's
    'search-apnic-not-arin@apnic.net' referral), never a network's contact."""
    dom = email.lower().rsplit("@", 1)[-1]
    return any(dom == d or dom.endswith("." + d) for d in
               ("apnic.net", "arin.net", "ripe.net", "lacnic.net",
                "afrinic.net", "iana.org"))

  # ------------------------------------------------------------- sources
  def ip_asn(self, ip):
    d = self._get(self.RIPESTAT.format("network-info", urllib.parse.quote(ip, safe=":")))
    asns = ((d or {}).get("data") or {}).get("asns") or []
    try:
      if asns:
        return int(asns[0])
    except (TypeError, ValueError):
      pass
    return self._cymru(ip)[0]

  def covering_owner(self, ip):
    """(ASN, prefix) announcing the wider block around an IP (its /32 for IPv6,
    /16 for IPv4), to tell address space an operator owns from the network
    that announces a more specific part of it."""
    if not self.enabled or not ip:
      return None, None
    try:
      net = ipaddress.ip_network(f"{ip}/{32 if ':' in ip else 16}", strict=False)
    except ValueError:
      return None, None
    d = self._get(self.RIPESTAT.format("prefix-overview",
                                       urllib.parse.quote(str(net.network_address), safe=":")))
    data = (d or {}).get("data") or {}
    for a in data.get("asns") or []:
      try:
        return int(a["asn"]), data.get("resource")
      except (KeyError, TypeError, ValueError):
        continue
    return None, None

  GEO_CACHE_DAYS = 30
  FAST_FAIL_HOSTS = ("stat.ripe.net", "ipinfo.io", "ip-api.com")

  def prefetch(self, asns, target_ip=None):
    """Fetch the RIPEstat lookups a trace will need in parallel, so their
    waits overlap. Results land in the request cache; errors are recorded
    as usual and never raised."""
    if not self.enabled:
      return
    urls = [self.RIPESTAT.format("as-overview", f"AS{a}") for a in sorted(set(asns))]
    if target_ip:
      urls.append(self.RIPESTAT.format("geoloc", urllib.parse.quote(target_ip, safe=":")))
    urls = [u for u in urls if u not in self._cache]
    if len(urls) < 2:
      return
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(8, len(urls))) as ex:
      list(ex.map(self._get, urls))

  @staticmethod
  def _geo_cache_path():
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(
        os.path.expanduser("~"), ".cache")
    return os.path.join(base, "mtr_analyzer", "ip_geo.json")

  def _geo_cache_read(self, ip):
    try:
      with open(self._geo_cache_path()) as fh:
        e = json.load(fh).get(ip)
      if e and time.time() - e["t"] < self.GEO_CACHE_DAYS * 86400:
        return (e["place"], float(e["lat"]), float(e["lon"]))
    except Exception:
      pass
    return None

  def _geo_cache_write(self, ip, g):
    try:
      path = self._geo_cache_path()
      os.makedirs(os.path.dirname(path), exist_ok=True)
      try:
        with open(path) as fh:
          data = json.load(fh)
      except Exception:
        data = {}
      data[ip] = {"place": g[0], "lat": g[1], "lon": g[2], "t": time.time()}
      with open(path, "w") as fh:
        json.dump(data, fh)
    except Exception:
      pass   # a cache that can't be written must never stop the analysis

  def ip_geo(self, ip):
    """(place, lat, lon) of an IP, or None. Sources, in order: the on-disk
    cache, RIPEstat, then ipinfo.io and ip-api.com as fallbacks. After a
    None, self.geo_failed is True when a lookup errored (vs. no data)."""
    self.geo_failed = False
    g = self._geo_cache_read(ip)
    if g:
      return g
    errs = len(self.errors)
    g = self._ip_geo_ripe(ip) or self._ip_geo_ipinfo(ip) or self._ip_geo_ipapi(ip)
    if g:
      self._geo_cache_write(ip, g)
    else:
      self.geo_failed = len(self.errors) > errs
    return g

  def _ip_geo_ipinfo(self, ip):
    d = self._get("https://ipinfo.io/%s/json" % urllib.parse.quote(ip, safe=":"))
    try:
      lat, lon = (float(x) for x in (d or {}).get("loc", "").split(","))
    except ValueError:
      return None
    city, cc = d.get("city"), d.get("country")
    return (f"{city}, {cc}" if city and cc else city or cc or "unknown", lat, lon)

  def _ip_geo_ipapi(self, ip):
    d = self._get("http://ip-api.com/json/%s?fields=status,city,countryCode,lat,lon"
                  % urllib.parse.quote(ip, safe=":"))
    if not d or d.get("status") != "success" or d.get("lat") is None:
      return None
    city, cc = d.get("city"), d.get("countryCode")
    return (f"{city}, {cc}" if city and cc else city or cc or "unknown",
            float(d["lat"]), float(d["lon"]))

  def _ip_geo_ripe(self, ip):
    d = self._get(self.RIPESTAT.format("geoloc", urllib.parse.quote(ip, safe=":")))
    best = None
    for res in ((d or {}).get("data") or {}).get("located_resources") or []:
      for loc in res.get("locations") or []:
        if loc.get("latitude") is None or loc.get("longitude") is None:
          continue
        if best is None or (loc.get("covered_percentage") or 0) > \
            (best.get("covered_percentage") or 0):
          best = loc
    if not best:
      return None
    place = best.get("city") or best.get("country") or "unknown"
    if best.get("city") and best.get("country"):
      place = f"{best['city']}, {best['country']}"
    return (place, float(best["latitude"]), float(best["longitude"]))

  def asn_name(self, asn, ip=None):
    d = self._get(self.RIPESTAT.format("as-overview", f"AS{asn}"))
    name = ((d or {}).get("data") or {}).get("holder")
    if not name and ip:
      c_asn, c_name = self._cymru(ip)
      name = c_name if c_asn == asn else None
    return name

  def peeringdb_contact(self, asn):
    headers = (
        {"Authorization": f"Api-Key {self.peeringdb_key}"}
        if self.peeringdb_key else None
    )
    nets = ((self._get(self.PDB_NET.format(asn), headers) or {}).get("data") or [])
    if not nets or not nets[0].get("id"):
      return None, None
    pocs = [p for p in ((self._get(self.PDB_POC.format(nets[0]["id"]), headers)
                         or {}).get("data") or []) if p.get("email")]
    if not pocs:
      return None, None

    def is_noc(p):
      return p.get("role") == "NOC" or bool(
          self._NOC_NAME_RE.search(f"{p.get('name') or ''} {p['email']}"))

    def rank(p):
      # 1. the ISP NOC (role NOC, or a contact named / addressed as NOC under
      #    any role, e.g. Technical "IP NOC"); 2. the other contacts by role,
      #    peering-desk contacts last within a role (they handle peering
      #    requests, not link faults)
      role = p.get("role")
      peering = bool(re.search(r"(?i)peering", f"{p.get('name') or ''} {p['email']}"))
      if is_noc(p):
        return (0, 0 if role == "NOC" else 1, 0)
      idx = self.POC_ROLES.index(role) if role in self.POC_ROLES else len(self.POC_ROLES)
      return (1, idx, int(peering))

    p = min(pocs, key=rank)
    label = "NOC" if is_noc(p) else (p.get("role") or "other")
    extra = [x for x in (f"role {p.get('role')}" if label != p.get("role") else "",
                         p.get("name") or "",
                         f"phone {p['phone']}" if p.get("phone") else "") if x]
    return p["email"], (f"PeeringDB {label} contact"
                        + (f": {', '.join(extra)}" if extra else ""))

  @staticmethod
  def _rdap_contacts(obj):
    """Returns (emails_by_role, org_name) from an RDAP object."""
    emails = {}
    org = None

    def walk(entity):
      nonlocal org
      roles = entity.get("roles") or []
      vcard = entity.get("vcardArray")
      fn, email = None, None
      if isinstance(vcard, list) and len(vcard) > 1:
        for prop in vcard[1]:
          if not isinstance(prop, list) or len(prop) < 4:
            continue
          if prop[0] == "fn":
            fn = prop[3]
          elif prop[0] == "email" and not email:
            email = prop[3]
      for role in roles:
        if email:
          emails.setdefault(role, email)
        if role == "registrant" and fn and not org:
          org = fn
      for sub in entity.get("entities") or []:
        walk(sub)

    for ent in (obj or {}).get("entities") or []:
      walk(ent)
    # Some registries (e.g. APNIC) put the abuse mailbox only in remarks
    if "abuse" not in emails:
      for rem in (obj or {}).get("remarks") or []:
        for line in rem.get("description") or []:
          if "abuse" in line.lower():
            m = NetworkLookup.EMAIL_RE.search(line)
            if m:
              emails["abuse"] = m.group(0)
    return emails, org

  def rdap_contact(self, kind, key):
    """(fault_email, fault_src, abuse_email, abuse_src, org) from RDAP."""
    d = self._get(self.RDAP.format(kind, urllib.parse.quote(str(key), safe=":/")))
    if not d:
      return None, None, None, None, None
    emails, org = self._rdap_contacts(d)
    emails = {r: e for r, e in emails.items() if not self._registry_email(e)}
    org = org or d.get("name")
    fault = fault_src = None
    for role in self.FAULT_ROLES:
      e = emails.get(role)
      if e and e != emails.get("abuse"):
        fault, fault_src = e, f"RDAP {role} contact ({kind} record)"
        break
    abuse = emails.get("abuse")
    return (fault, fault_src, abuse,
            f"RDAP abuse contact ({kind} record)" if abuse else None, org)

  def resolve(self, hostname):
    """IP for a hop that mtr printed as a hostname only."""
    if not self.enabled or not hostname:
      return None
    key = ("dns", hostname)
    if key not in self._cache:
      ip = None
      try:
        ip = socket.getaddrinfo(hostname.rstrip("."), None)[0][4][0]
      except Exception:
        pass
      if not ip:
        for full in self.complete_truncated(hostname):
          try:
            ip = socket.getaddrinfo(full, None)[0][4][0]
          except Exception:
            continue
          self.completed[hostname] = full
          break
      self._cache[key] = ip
    return self._cache[key]

  TLD_GUESSES = ("net", "com", "org", "edu", "io", "co", "uk")

  # Carrier domains used in router names -> ASN (used only when no IP can be
  # resolved from the hostname; the result is reported as inferred)
  DOMAIN_ASN = {
      "twelve99.net": 1299, "telia.net": 1299, "cogentco.com": 174,
      "ntt.net": 2914, "gtt.net": 3257, "he.net": 6939, "level3.net": 3356,
      "lumen.tech": 3356, "zayo.com": 6461, "tata.net": 6453,
      "tatacommunications.com": 6453, "seabone.net": 6762, "cw.net": 1273,
      "telstra.net": 1221, "akamai.com": 20940, "akamaitechnologies.com": 20940,
      "pccwglobal.net": 3491, "sg.net": 4637, "seacomnet.com": 37100,
  }

  def hostname_domain(self, hostname):
    """(completed hostname, registrable domain) for a hostname-only hop."""
    host = (hostname or "").rstrip(".").lower()
    if host.count(".") < 1:
      return None, None
    names = [host] + self.complete_truncated(host)
    for name in names:
      labels = name.split(".")
      for n in (2, 3):
        dom = ".".join(labels[-n:])
        if len(labels) > n - 1 and dom in self.DOMAIN_ASN:
          return name, dom
    # unknown domain: use the first completed candidate's (or the name's) last two labels
    name = names[1] if len(names) > 1 else host
    labels = name.split(".")
    if len(labels) < 2 or labels[-1] not in self.TLD_GUESSES:
      return None, None
    return name, ".".join(labels[-2:])

  def complete_truncated(self, hostname):
    """Candidate full names for an mtr-truncated hostname (cut inside the
    final label, usually the TLD: 'x.twelve99.n' -> 'x.twelve99.net')."""
    host = hostname.rstrip(".")
    if len(host) < 15 or host.count(".") < 2:
      return []
    head, _, last = host.rpartition(".")
    if not last or len(last) >= 3 and last in self.TLD_GUESSES:
      return []
    return [f"{head}.{t}" for t in self.TLD_GUESSES if t.startswith(last)]

  def network_info(self, ip, trace_asn=None):
    """ASN, organisation and best escalation email for an IP."""
    info = {"ip": ip, "asn": trace_asn, "org": None, "escalation_email": None,
            "email_source": None, "abuse_email": None}
    if not self.enabled:
      info["org"] = f"AS{trace_asn}" if trace_asn else None
      info["email_source"] = "lookups disabled"
      return info
    asn = trace_asn or (self.ip_asn(ip) if ip else None)
    info["asn"] = asn
    fault = fault_src = abuse = abuse_src = rdap_org = None
    errs0 = len(self.errors)
    if asn:
      fault, fault_src = self.peeringdb_contact(asn)
    if ip:
      f, fs, abuse, abuse_src, rdap_org = self.rdap_contact("ip", ip)
      if not fault:
        fault, fault_src = f, fs
    if asn and (not fault or not abuse):
      f, fs, a, as_, org2 = self.rdap_contact("autnum", asn)
      if not fault:
        fault, fault_src = f, fs
      if not abuse:
        abuse, abuse_src = a, as_
      rdap_org = rdap_org or org2
    if ip and not fault:
      f, fs, a, as_ = self._whois_cli(ip)
      fault, fault_src = f, fs
      if not abuse:
        abuse, abuse_src = a, as_
    info["org"] = (self.asn_name(asn, ip) or rdap_org) if asn else rdap_org
    info["abuse_email"] = abuse
    if fault:
      info["escalation_email"], info["email_source"] = fault, fault_src
    elif abuse:
      info["escalation_email"] = abuse
      info["email_source"] = (f"{abuse_src}; abuse mailbox only (spam / security),"
                              " no NOC or technical contact found")
    else:
      info["email_source"] = "not found"
      if len(self.errors) > errs0:
        info["email_source"] = ("not found: a contact lookup failed (timeout /"
                                " network), check PeeringDB / RDAP manually")
    return info


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------
def _strip_colon(tok):
  """Drop a trailing ':' (or ',') from a header token such as '1.2.3.4:',
  keeping IPv6 addresses that legitimately end in '::'."""
  try:
    ipaddress.ip_address(tok)
    return tok
  except ValueError:
    return tok.rstrip(":,;")


def parse_host(host_part):
  asn = None
  m = re.search(r"\bAS(\d+|\?\?\?)(?=\s|$)", host_part)
  if m and m.group(1).isdigit():
    asn = int(m.group(1))
  rest = re.sub(r"\bAS(\d+|\?\?\?)(?=\s|$)", " ", host_part)
  ip = None
  # Prefer an address inside parentheses ("host (1.2.3.4)").
  for cand in re.findall(r"\(([^)]+)\)", rest) + rest.split():
    ip = _valid_ip(cand)
    if ip:
      break
  names = [t for t in re.sub(r"\([^)]*\)", " ", rest).split()
           if not _valid_ip(t) and re.search(r"[A-Za-z]", t) and t != "???"]
  dotted = [t for t in names if "." in t or "-" in t]
  hostname = (dotted or names or [None])[-1]
  if not ip:
    # Address glued to other text by a mangled export ("3171363.216.140.237"):
    # take the longest valid IPv4 address at the end of a token.
    for tok in rest.split():
      for k in range(len(tok)):
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", tok[k:]) and _valid_ip(tok[k:]):
          ip = _valid_ip(tok[k:])
          break
      if ip:
        break
  if not ip and not hostname:
    # Keep whatever mtr printed (e.g. an IPv6 address it cut short) so the
    # report shows something more useful than ???
    raw = [t for t in rest.split() if t != "???"]
    hostname = raw[-1] if raw else None
  return asn, ip, hostname


def hop_matches(h, ip):
  """Is this hop the given IP? Handles hostname-only hops whose name encodes
  the address (e.g. a23-45-13-229.deploy... for 23.45.13.229)."""
  if not ip:
    return False
  if h.get("ip"):
    return h["ip"] == ip
  name = (h.get("hostname") or "").lower()
  return bool(name) and (ip in name or ip.replace(".", "-") in name
                         or ip.replace(":", "-") in name)


_V6_HOST_RE = re.compile(r"^g([0-9a-f]{4})((?:-[0-9a-f]{1,4}){2,7})$", re.I)


def decode_v6_hostname(name):
  """IPv6 prefix encoded in a dashed hostname such as g2600-1417-0005-0000-0000.

  Returns (prefix address, groups) or None. mtr often truncates these names,
  so fewer than 8 groups is a prefix, padded with zeros for lookups.
  """
  m = _V6_HOST_RE.match((name or "").strip().lower())
  if not m:
    return None
  groups = [m.group(1)] + m.group(2).lstrip("-").split("-")
  try:
    addr = ipaddress.IPv6Address(":".join(groups + ["0"] * (8 - len(groups)))
                                 if len(groups) == 8 else
                                 ":".join(groups) + "::")
  except ValueError:
    return None
  return str(addr), [int(g, 16) for g in groups]


def normalize_text(text):
  """Undo the line-break and spacing damage Excel, CSV and chat tools do."""
  text = str(text)
  text = re.sub(r"_x000[dD]_", "", text)          # Excel-escaped carriage returns
  text = text.replace("\r\n", "\n").replace("\r", "\n")
  text = text.replace("\\n", "\n")                 # literal "\n" from JSON/CSV exports
  for ch in ("\xa0", " ", " ", "\t"):
    text = text.replace(ch, " ")
  return text


# Hop marker at the start of a line: "1.", "1.|--", "1.|", "1)", or a bare
# "1" followed by something that looks like a host.
_HOST_AHEAD = (r"(?=AS[\d?]|\?\?\?|[A-Za-z]|\(waiting|\((?:no route|host unreach|"
               r"net(?:work)? unreach|administratively|communication)|\[|\d{1,3}(?:\.\d{1,3}){3}\b"
               r"|[0-9A-Fa-f]{1,4}[:-][0-9A-Fa-f:]*)")
HOP_MARK_RE = re.compile(
    r"^\s*(\d{1,3})(?:\.\s*\|--|\.\s*\|`--|\.\s*\||\.(?![\d.])|\))\s*" + _HOST_AHEAD
    + r"|^\s*(\d{1,3})\s+(?=AS[\d?]|\?\?\?\s)")
# Same marker anywhere in a line (for traces collapsed onto one line)
_INLINE_MARK_RE = re.compile(
    r"(?<=\s)(?=\d{1,3}\.(?:\s*\|--\s*|\s*\|\s*|\s+)" + _HOST_AHEAD + ")")
# Line prefixes added by remote-exec tools: "12:36:21: 23.61.201.194: " or "23.61.201.194: "
_PREFIX_RE = re.compile(
    r"^\s*(?:\d{1,2}:\d{2}:\d{2}:\s*)?(?:\d{1,3}(?:\.\d{1,3}){3}):\s+"
    r"(?=Start:|HOST:|Loss%|\d{1,3}\.)")
HOP_RE = HOP_MARK_RE  # backwards compatibility

_COLUMN_ALIASES = {
    "loss%": "loss", "loss": "loss", "snt": "snt", "sent": "snt",
    "last": "last", "avg": "avg", "avg(ms)": "avg", "best": "best",
    "wrst": "wrst", "worst": "wrst", "stdev": "stdev", "drop": "drop",
    "rcv": "rcv", "gmean": "gmean", "jttr": "jttr", "javg": "javg",
    "jmax": "jmax", "jint": "jint", "city": "city", "location": "city",
}
_DEFAULT_COLS = ["snt", "last", "avg", "best", "wrst", "stdev"]
_NUM_RE = re.compile(r"^(\d+(?:\.\d*)?)(%|ms)?$")
_SNT_CANDIDATES = [10, 20, 25, 30, 40, 50, 60, 100, 200]


def _num(tok):
  m = _NUM_RE.match(tok)
  return (float(m.group(1)), m.group(2)) if m else (None, None)


def _header_columns(line):
  """Column names after Loss% in a header line, or None if not a header."""
  toks = line.split()
  low = [t.lower() for t in toks]
  if "loss%" not in low:
    return None
  i = low.index("loss%")
  return [_COLUMN_ALIASES.get(t, t) for t in low[i + 1:]]


def _only_columns(line):
  toks = line.lower().split()
  return toks and all(t in _COLUMN_ALIASES for t in toks)


def _infer_snt(losses):
  vals = [l for l in losses if 0 < l < 100]
  if not vals:
    return None
  for n in _SNT_CANDIDATES:
    if all(abs(l * n / 100.0 - round(l * n / 100.0)) < 0.06 for l in vals):
      return n
  return None


def _target_from_mtr(line):
  m = re.search(r"\bmtr\b(.*)$", line)
  if not m:
    return None
  best = None
  skip = False
  for tok in m.group(1).split():
    tok = tok.strip("'\"`;")
    if skip:      # value of "-a ADDR": the source address to bind to
      skip = False
      continue
    if tok in ("-a", "--address"):
      skip = True
      continue
    if not tok or tok.startswith("-"):
      continue
    if _valid_ip(tok) or re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}", tok):
      best = tok
  return best


# Interactive mtr prints these instead of a host when the probe for that hop
# is refused (ICMP unreachable): "8. (no route to host)"
_UNREACH_RE = re.compile(
    r"^\(?((?:no route to host|host unreachable|net(?:work)? unreachable"
    r"|administratively prohibited|communication administratively prohibited))\)?$",
    re.I)


def _unreachable_reason(toks):
  words = [t for t in toks if t not in ("???", "AS???") and not re.fullmatch(r"AS\d+", t)]
  m = _UNREACH_RE.match(" ".join(words).strip())
  return m.group(1).lower() if m else None


def _parse_hop_tokens(n, toks, cols):
  """Parse one hop's tokens (host part + stats) using the header columns."""
  reason = _unreachable_reason(toks)
  if reason:
    # An explicit refusal, not mere silence: a silent hop that keeps the reason
    return {"hop": n, "asn": None, "ip": None, "hostname": None, "loss": 100.0,
            "snt": None, "last": None, "avg": None, "best": None, "wrst": None,
            "stdev": None, "unreachable": reason}
  if toks and toks[0].startswith("(waiting") or (
      toks and all(t in ("???", "AS???") for t in toks)):
    # "(waiting for reply)" or a bare "???" with no stats (mtr cut off before
    # printing the row): a silent hop
    return {"hop": n, "asn": None, "ip": None, "hostname": None, "loss": 100.0,
            "snt": None, "last": None, "avg": None, "best": None, "wrst": None,
            "stdev": None}
  loss_idx = next((i for i, t in enumerate(toks) if re.fullmatch(r"\d+(\.\d+)?%", t)), None)
  if loss_idx is None:
    host_idx = next((i for i, t in enumerate(toks) if t == "???" or _valid_ip(t)), -1)
    loss_idx = next((i for i in range(host_idx + 1, len(toks))
                     if _num(toks[i])[0] is not None and _num(toks[i])[1] != "ms"), None)
  if loss_idx is None or loss_idx == 0 and not toks[0].endswith("%"):
    if loss_idx is None:
      return None
  loss, _ = _num(toks[loss_idx])
  if loss is None or loss > 100:
    return None
  asn, ip, hostname = parse_host(" ".join(toks[:loss_idx]))
  vals = {}
  cols = cols or _DEFAULT_COLS
  ci = 0
  for tok in toks[loss_idx + 1:]:
    v, unit = _num(tok)
    if v is None:
      break
    if ci < len(cols):
      col = cols[ci]
      if unit == "ms" and col == "snt":   # "0.0%  1.0ms": only an RTT given
        col = "avg"
      vals.setdefault(col, v)
    ci += 1
  if hostname is None:   # hostname wrapped onto a following line (KTR format)
    tail = [t for t in toks[loss_idx + 1:] if re.search(r"[A-Za-z].*\.[A-Za-z]", t)]
    hostname = tail[-1] if tail else None
  return {"hop": n, "asn": asn, "ip": ip, "hostname": hostname, "loss": loss,
          "snt": int(vals["snt"]) if vals.get("snt") else None,
          "last": vals.get("last"), "avg": vals.get("avg"), "best": vals.get("best"),
          "wrst": vals.get("wrst"), "stdev": vals.get("stdev")}


def parse_traces(trace_text):
  """Splits a cell into traces and parses each one.

  Handles standard mtr report/wide output, -z/-b variants, remote-exec line
  prefixes, rows wrapped across lines, collapsed one-line traces, headers
  with missing columns (no StDev, no Last, ...), KTR/ASName tables, and
  several traces in one cell (e.g. forward and reverse).
  """
  lines = []
  for raw in normalize_text(trace_text).split("\n"):
    raw = _PREFIX_RE.sub("", raw)
    m = re.match(r"^\s*(\d{1,3})(?:\s*-\s*(\d{1,3}))?\s+Unknown\b", raw)
    if m:   # "9-11 Unknown 100%" / "21 Unknown 100%": silent hops
      lines.extend(f"{k}. (waiting for reply)"
                   for k in range(int(m.group(1)), int(m.group(2) or m.group(1)) + 1))
      continue
    if (_header_columns(raw) is not None or HOP_MARK_RE.match(raw)) and \
        len(_INLINE_MARK_RE.findall(" " + raw)) >= 1:
      parts = _INLINE_MARK_RE.split(" " + raw)
      if len(parts) > 1:
        lines.extend(p for p in parts if p.strip())
        continue
    lines.append(raw)

  segments = []

  def new_seg(meta=None):
    seg = {"source": None, "destination": None, "cols": None, "hops": [],
           "raw_hops": []}
    if meta:
      seg.update({k: v for k, v in meta.items() if v})
    return seg

  cur = new_seg()
  pending = {}
  header_open = False
  rec = None   # current hop: [n, tokens]

  def close_hop():
    nonlocal rec
    if rec is not None:
      cur["raw_hops"].append(rec)
      rec = None

  def close_seg():
    nonlocal cur
    close_hop()
    if cur["raw_hops"]:
      segments.append(cur)
    cur = new_seg(dict(pending))
    pending.clear()

  for raw in lines:
    line = raw.strip()
    if not line:
      continue
    meta = {}
    m = re.search(r"(?i)\b(?:traces?|mtr)\s+from\s+(\S+)\s+to\s+(\S+)", line)
    if m:
      meta = {"source": _strip_colon(m.group(1)),
              "destination": _strip_colon(m.group(2))}
    m = re.search(r"(?i)\breport\s+from\s+(\S+)\s+to\s+(\S+)(?:\s+\(([^)]+)\))?", line)
    if m:
      meta = {"source": _strip_colon(m.group(1)),
              "destination": _strip_colon(m.group(3) or m.group(2))}
    m = re.match(r"(?i)^(?:source|src)\s*:\s*(\S+)", line)
    if m:
      meta["source"] = m.group(1)
    # Interactive (non-report) mtr title: "src-host (1.2.3.4) -> dst (5.6.7.8)"
    m = re.match(r"^(\S+)(?:\s+\(([^)]+)\))?\s+->\s+(\S+)(?:\s+\(([^)]+)\))?", line)
    if m and not HOP_MARK_RE.match(raw):
      meta = {"source": m.group(1), "destination": m.group(4) or m.group(3)}
    m = re.search(r"(?i)(?:^|\|)\s*(?:destination|dest|target(?:\s+ip)?)\s*:\s*(\S+)", line)
    if m and not HOP_MARK_RE.match(raw):
      meta["destination"] = m.group(1)
    if re.search(r"\bmtr\b", line) and not HOP_MARK_RE.match(raw):
      t = _target_from_mtr(line)
      if t:
        meta.setdefault("destination", t)
    starts_trace = bool(meta) or re.match(r"(?i)^(?:start|command)\s*:", line)
    if starts_trace and not HOP_MARK_RE.match(raw):
      if cur["raw_hops"] or rec is not None:
        pending.update({k: v for k, v in meta.items() if v})
        close_seg()
      else:
        for k, v in meta.items():
          if v and not (k == "destination" and cur.get("destination")
                        and _valid_ip(cur["destination"])):
            cur[k] = v
      header_open = False
      continue
    cols = _header_columns(line)
    if cols is not None:
      if cur["raw_hops"] or rec is not None:
        close_seg()
      cur["cols"] = [c for c in cols]
      m = re.match(r"^HOST:\s*(\S+)", line)
      if m and m.group(1).lower() != "loss%":
        cur["source"] = cur.get("source") or m.group(1)
      header_open = True
      continue
    if header_open and _only_columns(line) and cur["cols"] is not None:
      cur["cols"] += [_COLUMN_ALIASES[t.lower()] for t in line.split()]
      continue
    m = re.match(r"^HOST:\s*(\S+)\s*$", line)
    if m:
      cur["source"] = cur.get("source") or m.group(1)
      continue
    header_open = False
    m = HOP_MARK_RE.match(raw)
    if m:
      n = int(m.group(1) or m.group(2))
      close_hop()
      last_n = cur["raw_hops"][-1][0] if cur["raw_hops"] else 0
      if cur["raw_hops"] and n <= last_n:
        close_seg()
      rec = [n, raw[m.end():].split()]
      continue
    if rec is not None:
      toks = line.split()
      lead = 0
      while lead < len(toks) and _num(toks[lead])[0] is not None:
        lead += 1
      rest_words = all(re.fullmatch(r"[A-Za-z][\w.\-]*", t) for t in toks[lead:])
      numeric = lead > 0 and rest_words and len(toks) - lead <= 3
      words = len(toks) <= 3 and rest_words
      # Row wrapped before its stats: take the rest (host and/or numbers).
      has_stats_yet = sum(_num(t)[0] is not None for t in rec[1]) >= 2
      wrapped = not has_stats_yet and not re.search(r"[$#@`=]|\bmtr\b", line)
      numeric = numeric or wrapped
      if numeric or words:
        rec[1].extend(toks)
        continue
      close_hop()
  close_seg()

  out = []
  for seg in segments:
    hops = []
    for n, toks in seg["raw_hops"]:
      h = _parse_hop_tokens(n, toks, seg["cols"])
      if h:
        hops.append(h)
    if not hops:
      continue
    notes = []
    snts = [h["snt"] for h in hops if h["snt"]]
    probes = max(set(snts), key=snts.count) if snts else _infer_snt([h["loss"] for h in hops])
    if not snts:
      notes.append(
          f"Probe count not in trace; inferred {probes} from the loss percentages"
          if probes else "Probe count not in trace; assumed 10 (lowest confidence)")
      probes = probes or 10
    if any(h["stdev"] is None and h["best"] is not None and h["wrst"] is not None
           for h in hops):
      notes.append("StDev not in trace; estimated as (Wrst - Best) / 4")
    if all(h["best"] is None or h["wrst"] is None for h in hops):
      notes.append("Trace has no Best/Wrst columns: latency patterns can't be read,"
                   " so only the carry-forward rule is applied")
    for h in hops:
      h["snt"] = h["snt"] or probes
      if h["stdev"] is None and h["best"] is not None and h["wrst"] is not None:
        h["stdev"] = round((h["wrst"] - h["best"]) / 4.0, 1)
      if h["avg"] is None and h["last"] is not None and h["best"] is None:
        h["avg"] = h["last"]
      h["replies"] = int(round(h["snt"] * (1.0 - h["loss"] / 100.0)))
      h["lost"] = h["snt"] - h["replies"]
    dest = seg.get("destination")
    if dest and not _valid_ip(dest) and not re.search(r"[A-Za-z]", dest):
      dest = None
    out.append({"source": seg.get("source"), "destination": dest,
                "probes": probes, "hops": hops, "notes": notes})
  return out


def parse_trace(trace_text):
  """First trace in the text: (source, destination, probes, hops)."""
  traces = parse_traces(trace_text)
  if not traces:
    return None, None, 0, []
  t = traces[0]
  return t["source"], t["destination"], t["probes"], t["hops"]


# --------------------------------------------------------------------------
# Analyzer
# --------------------------------------------------------------------------
class MTRAnalyzer:

  def __init__(self, lookup=None):
    self.lookup = lookup or NetworkLookup(enabled=False)

  # ---------------------------------------------------------------- entry
  def analyze(self, trace_text, destination=None, expected_rtt_ms=None):
    """Analyzes every trace in the text; the first one is the primary record.

    Cells often hold a forward and a reverse trace. The first trace decides
    the label; the others are summarised in "other_traces".
    """
    traces = parse_traces(trace_text)
    if not traces:
      return self._analyze_one(trace_text, None, destination, expected_rtt_ms)
    recs = [self._analyze_one(trace_text, t, destination if i == 0 else None,
                              expected_rtt_ms)
            for i, t in enumerate(traces)]
    primary = recs[0]
    primary["traces_in_row"] = len(recs)
    primary["other_traces"] = [
        f"Trace {i + 1} ({r['source'] or '?'} -> {r['destination'] or '?'}):"
        f" {r['label']} ({r['verdict']}, {r['confidence']})"
        for i, r in enumerate(recs[1:], start=1)]
    return primary

  def _analyze_one(self, trace_text, parsed, destination=None, expected_rtt_ms=None):
    if parsed:
      source, parsed_dest, snt, hops = (parsed["source"], parsed["destination"],
                                        parsed["probes"], parsed["hops"])
    else:
      source, parsed_dest, snt, hops = None, None, 0, []
    target = destination or parsed_dest
    rec = {
        "source": source, "destination": target, "probes_sent": snt,
        "label": None, "label_justification": None,
        "issue_type": "none", "verdict": "cosmetic", "confidence": "low",
        "real_loss_pct": 0.0, "start_hop": None, "responsible": None,
        "boundary": None, "interconnect": None, "latency_issue": None,
        "loss_cause": None, "findings": None,
        "justification": [], "cosmetic": [], "secondary": [],
        "human_review": False,
    }
    if parsed:
      rec["secondary"].extend(parsed["notes"])
      rec["hops"] = [{k: h.get(k) for k in ("hop", "asn", "ip", "hostname", "loss",
                                            "snt", "last", "avg", "best", "wrst",
                                            "stdev", "unreachable") if k != "unreachable"
                           or h.get(k)} for h in hops]
    if not hops:
      rec.update(label="Unparsed", human_review=True,
                 label_justification=(
                     "Could not parse any hops from the trace. First lines: "
                     + " / ".join(l.strip()[:80] for l in
                                  normalize_text(trace_text).split("\n")
                                  if l.strip())[:3 * 83]))
      return rec
    # Explicit target (header, command line or input column) vs. inferred.
    explicit_ip = _valid_ip(target or "")
    if not target:
      target = hops[-1]["ip"]
      rec["destination"] = target
    target_ip = _valid_ip(target or "")
    ceiling = confidence_ceiling(snt)

    # Step 3: routing loop
    if self._routing_loop(rec, hops, explicit_ip, ceiling):
      return self._finish(rec, hops)
    self._loop_hint(rec, hops, explicit_ip)
    # Step 4: blackhole
    if self._blackhole(rec, hops, explicit_ip, ceiling):
      return self._finish(rec, hops)

    # Step 5: ignore silent hops
    resp = [h for h in hops if h["replies"] > 0]
    dest = hops[-1]
    # Not reached: the last row answers but is not the target. A row printed as
    # a hostname only counts as the target only if its name encodes the target
    # or resolves to it; a trace that stops at such a row is incomplete.
    unreached = False
    if explicit_ip and target_ip and dest["replies"] > 0:
      if dest.get("ip"):
        unreached = not hop_matches(dest, target_ip)
      elif dest.get("hostname"):
        dec = decode_v6_hostname(dest["hostname"])
        if dec:
          # Decoded prefix vs target: a mismatch proves another router; a
          # match on a truncated name can't prove the target was reached.
          tgt = ipaddress.IPv6Address(target_ip) if ":" in target_ip else None
          tgt_groups = ([int(g, 16) for g in tgt.exploded.split(":")]
                        if tgt else None)
          unreached = tgt_groups is None or dec[1] != tgt_groups[:len(dec[1])]
          if not unreached and len(dec[1]) < 8:
            rec["secondary"].append(
                f"Last row's hostname {dest['hostname']} is truncated and only"
                f" matches the target's prefix: can't confirm the target was"
                " reached")
        else:
          unreached = not (hop_matches(dest, target_ip)
                           or self.lookup.resolve(dest["hostname"]) == target_ip)
    if unreached:
      rec["secondary"].append(
          f"Last row ({hop_ref(dest)}) is not the target {target}: the trace"
          " may not have reached the destination")
      rec["human_review"] = True

    rec["unreached"] = unreached

    # Step 6: persistent loss
    for i, h in enumerate(resp):
      h["P"] = min(x["loss"] for x in resp[i:])

    # Step 7: start hop
    start = next((h for h in resp if is_real_loss_level(h["P"], snt)), None)

    # Same address on the last consecutive rows (e.g. hops 6 and 7)
    repeated = []
    if dest.get("ip") and dest["replies"] > 0:
      for h in reversed(hops):
        if h.get("ip") != dest["ip"] or h["replies"] == 0:
          break
        repeated.insert(0, h)
    suspected = bool(unreached and len(repeated) >= 2
                     and (start is None or start["hop"] >= repeated[0]["hop"]))

    if suspected:
      self._blackhole_suspected(rec, repeated, snt)
    elif start is not None:
      self._loss_verdict(rec, hops, resp, start, dest, snt, ceiling, unreached)
    else:
      rec["justification"].append(
          "No hop's loss persists to the destination above the"
          f" real-loss threshold ({threshold_text(snt)})")
      if dest["replies"] > 0 and dest["loss"] == 0:
        rec["justification"].append(
            f"Destination ({hop_ref(dest)}) shows 0% loss, so no loss on the"
            " path is real")
      if has_stats(dest):
        if dest["stdev"] <= stable_limit(dest["avg"]):
          rec["justification"].append(
              f"Destination latency is steady (StDev {fmt(dest['stdev'])}, Avg"
              f" {fmt(dest['avg'])} vs Best {fmt(dest['best'])}): no queuing"
              " reaches the destination")
        else:
          rec["justification"].append(
              f"Destination shows jitter (StDev {fmt(dest['stdev'])}, Avg"
              f" {fmt(dest['avg'])} vs Best {fmt(dest['best'])}); see the latency"
              " findings")
      if snt <= T["low_snt_max"]:
        rec["secondary"].append(
            f"A {snt}-probe trace can't rule out low-level loss: this means"
            " 'no real loss detected', not 'no loss'")
      rec["verdict"] = "cosmetic"
      rec["confidence"] = ceiling
      pct_min, min_lost = loss_threshold(snt)
      thr_eff = pct_min
      max_p = max((h["P"] for h in resp), default=0.0)
      loss_part = clip01(1 - max_p / thr_eff)
      dest_part = quietness(dest) if has_stats(dest) else 0.5
      rec["_clarity"] = (
          0.5 * loss_part + 0.5 * dest_part,
          f"highest persistent loss {fmt(max_p)}% against a {fmt(thr_eff)}%"
          f" threshold, destination StDev {fmt(dest['stdev'])} ms")

    self._loss_cosmetic_notes(rec, resp, start, snt)
    self._latency_cosmetic_notes(rec, resp)

    # Step 11: latency (path-length limit: input column, CLI, then geography)
    if self.lookup.enabled and len(hops) > 0:
      tip = target if _valid_ip(target or "") and is_public_ip(target) else None
      self.lookup.prefetch([h["asn"] for h in hops if h.get("asn")], tip)
    geo = self._geography(rec, hops, resp, source, target)
    rec["geography"] = geo
    if expected_rtt_ms:
      limit, why = expected_rtt_ms, " (expected RTT from the input)"
    elif T["path_length_flag_best_ms"]:
      limit, why = T["path_length_flag_best_ms"], " (--path-rtt-limit)"
    elif geo.get("expected_rtt_ms") is not None:
      limit = geo["expected_rtt_ms"]
      why = (f" ({geo['src_city']} -> {geo['dst_city']}, ~{geo['distance_km']:,} km,"
             + (" destination located by IP geolocation)"
                if (geo.get("dst_from") or "").startswith("IP geolocation")
                else " cities read from hostnames)"))
    else:
      limit, why = None, ""
    if limit and geo.get("expected_rtt_ms") is not None and \
        limit != geo["expected_rtt_ms"]:
      geo["text"] += f"; not used, the expected RTT of {fmt(limit)} ms{why} wins"
    lat = self._latency(rec, resp, limit, why, hops)
    if lat:
      rec["latency_issue"] = lat
      if start is None and not suspected:
        rec["issue_type"] = "latency_only"
        rec["verdict"] = lat["verdict"]
        conf = ceiling
        if lat["verdict"].startswith("likely"):
          conf = lower(conf)
        rec["confidence"] = conf
        rec["start_hop"] = lat["start_hop"]

    # Step 13: human review
    if rec["confidence"] == "low":
      rec["human_review"] = True
    if rec["issue_type"] in ("first_hop_loss", "mid_hop_loss") and \
        rec["verdict"].startswith("likely"):
      rec["human_review"] = True
    return self._finish(rec, hops)

  def _blackhole_suspected(self, rec, repeated, snt):
    """Target not reached and the last router answers at consecutive TTLs:
    traffic appears to stop at or just past it."""
    first, last = repeated[0], repeated[-1]
    tgt = rec["destination"]
    rows = (f"hops {first['hop']}-{last['hop']}" if len(repeated) > 1
            else f"hop {first['hop']}")
    losses = ", ".join(f"{fmt(h['loss'])}% ({h['lost']} of {h['snt']})"
                       for h in repeated)
    rec.update(issue_type="blackhole_suspected", verdict="likely_real",
               confidence="low", human_review=True, real_loss_pct=0.0,
               start_hop=self._hop_brief(first))
    rec["_start"] = first
    rec["_clarity"] = (0.3, "target not reached and the last router repeats at"
                            " consecutive hops; the rest of the path is unseen")
    mtr = f"mtr {'-6 ' if ':' in (tgt or '') else ''}-rwzc 100 {tgt}"
    rec["justification"] += [
        f"The same address ({first['ip']}) answers at {rows}, nothing beyond it"
        f" answers, and the target {tgt} was never reached: traffic appears to"
        " stop at or just past this router. A repeated address at consecutive"
        " hops is a typical sign of a discard route or traffic stalling in the"
        f" device. Its rows show {losses} loss, which is the router still"
        " answering ICMP while forwarding fails, not measured path loss",
        "This can also be ICMP filtering past this router or a trace cut off"
        f" after hop {last['hop']} (a full mtr run goes on to hop 30)",
        f"To confirm: (1) {mtr} to see every hop; (2) a TCP trace (see below);"
        " (3) the route to the target's prefix from a looking glass; (4) other"
        " sources failing toward the same prefix",
        f"If confirmed, escalate to the operator of hop {first['hop']}"
        f" ({first['ip']}) and Akamai's peering team"]

  # ------------------------------------------------------- loss (8 - 10)
  def _loss_verdict(self, rec, hops, resp, start, dest, snt, ceiling,
                    unreached=False):
    real = start["P"]
    if start["hop"] == hops[0]["hop"] and start["hop"] == 1:
      issue = "first_hop_loss"
    elif start is dest:
      issue = "last_hop_loss"
    else:
      issue = "mid_hop_loss"
    rec["issue_type"] = issue
    rec["real_loss_pct"] = real
    rec["start_hop"] = self._hop_brief(start)
    later = [h for h in resp if h["hop"] >= start["hop"]]

    rec["justification"].append(
        f"Loss first meets the real-loss threshold ({threshold_text(snt)}) at"
        f" {hop_ref(start)}: {fmt(start['loss'])}% ({start['lost']} of"
        f" {start['snt']} probes)" + (
            f", and persists to the {'last row' if unreached else 'destination'}"
            f" ({hop_ref(dest)}, {fmt(dest['loss'])}%)"
            if start is not dest else ""))

    # Last clean hop before the start hop
    clean = None
    for h in resp:
      if h["hop"] >= start["hop"]:
        break
      if (has_stats(h) and not is_real_loss_level(h["loss"], snt)
          and h["stdev"] <= stable_limit(h["avg"])):
        clean = h
    if clean:
      rec["justification"].append(
          f"Last clean hop before it: {hop_ref(clean)}, {fmt(clean['loss'])}%"
          f" loss, StDev {fmt(clean['stdev'])}")
    elif issue == "first_hop_loss":
      clean = {"hop": 0, "best": 0.0, "wrst": 0.0, "avg": 0.0, "virtual": True}

    # Step 9: congestion signature / steady
    congestion = steady = False
    usable = has_stats(start)
    if not usable:
      rec["secondary"].append(
          (f"{hop_ref(start).capitalize()} has only {start['replies']} replies:"
           if few_replies(start) else
           f"{hop_ref(start).capitalize()} has no Best / Wrst / StDev figures in"
           " this trace:") + " its latency figures are ignored")
    if usable and clean:
      wb_clean = max(clean["wrst"] - clean["best"], T["noise_floor_ms"])
      wb_start = start["wrst"] - start["best"]
      best_shift = start["best"] - clean["best"]
      jitter_ok, n_high, n_after = jitter_carries(start, later, dest)
      # Queuing is measured against the start hop's own Best (Wrst - Best),
      # so added distance at the start hop doesn't hide congestion.
      congestion = (start["stdev"] >= T["congestion_jitter_ms"]
                    and jitter_ok
                    and wb_start >= T["congestion_wb_factor"] * wb_clean)
    if usable:
      steady = all(
          h["stdev"] <= stable_limit(h["avg"])
          and (h["avg"] - h["best"]) <= T["steady_avg_best_ms"]
          for h in (start, dest) if has_stats(h))

    dest_quiet = (has_stats(dest)
                  and dest["stdev"] <= stable_limit(dest["avg"])
                  and (dest["avg"] - dest["best"])
                  <= max(T["steady_avg_best_ms"], 0.05 * dest["avg"]))
    loss_levels = [h["loss"] for h in later]
    spread = max(loss_levels) - min(loss_levels)
    uniform = spread <= max(T["uniform_loss_spread_pct"], 100.0 / snt + 1e-9)
    filtering = steady and (real >= T["icmp_filter_loss_pct"]
                            or dest["loss"] >= T["icmp_filter_loss_pct"])

    lat_txt = (f"Best {fmt(start['best'])}, Avg {fmt(start['avg'])}, Wrst"
               f" {fmt(start['wrst'])}, StDev {fmt(start['stdev'])}")
    # NOCC rule: first, mid and last hop loss that reaches the destination is
    # real regardless of latency. Latency only explains the cause.
    persistent = True
    # Step 10: verdict
    if congestion:
      verdict = "real"
      carried = (f"and stays at {fmt(T['congestion_jitter_ms'])} ms or more at"
                 f" {n_high} of {n_after} later hops, including the destination"
                 if n_after else "at the destination")
      rec["justification"].append(
          f"Congestion signature from hop {start['hop']}: StDev rises to"
          f" {fmt(start['stdev'])} {carried}; Wrst-Best is"
          f" {fmt(round(wb_start, 1))} ms against {fmt(round(wb_clean, 1))} ms at"
          " the clean hop: queues fill, then drop")
      if best_shift > T["congestion_best_tol_ms"]:
        rec["secondary"].append(
            f"Best also rises by {fmt(round(best_shift, 1))} ms at hop"
            f" {start['hop']}: added distance on top of the queuing")
    elif persistent:
      verdict = "real"
      if start is dest:
        rec["justification"].append(
            f"Loss appears at the destination ({hop_ref(dest)}, {fmt(dest['loss'])}%)"
            " with the hops before it clean: last hop loss at or above the"
            " real-loss threshold is real regardless of latency")
      else:
        if unreached:
          rec["justification"].append(
              f"Loss persists from hop {start['hop']} to the last row"
              f" ({fmt(min(loss_levels))}-{fmt(max(loss_levels))}% across"
              f" {len(later)} responding hops), but the target was not reached:"
              " the last router may only be rate-limiting ICMP")
        else:
          rec["justification"].append(
              f"Loss persists from hop {start['hop']} to the destination"
              f" ({fmt(min(loss_levels))}-{fmt(max(loss_levels))}% across"
              f" {len(later)} responding hops): loss that carries to the"
              " destination is real regardless of latency")
    elif filtering:
      verdict = "likely_cosmetic"
      rec["justification"].append(
          f"Loss of {fmt(max(real, dest['loss']))}% with steady latency ({lat_txt}):"
          " implausibly high for real loss, the signature of ICMP filtering")
    elif steady and issue == "last_hop_loss":
      verdict = "likely_cosmetic"
      rec["justification"].append(
          f"Latency at the destination is steady ({lat_txt}): the replies that"
          " came back show no queuing, so the destination is rate-limiting"
          " ICMP, not dropping traffic")
    elif steady and uniform:
      verdict = "likely_cosmetic"
      rec["justification"].append(
          f"Loss carries forward at a near-uniform level ({fmt(min(loss_levels))}"
          f"-{fmt(max(loss_levels))}%) with steady latency ({lat_txt}): no"
          " queuing, the signature of a device policing ICMP passing through"
          " it")
    elif real >= T["icmp_filter_loss_pct"]:
      verdict = "likely_cosmetic"
      rec["justification"].append(
          f"Persistent loss of {fmt(real)}% with no congestion signature:"
          " implausibly high for real loss (a path dropping half its packets"
          " would be unusable), the signature of ICMP filtering")
    elif dest_quiet:
      verdict = "likely_cosmetic"
      rec["justification"].append(
          f"Loss carries to the destination ({hop_ref(dest)}, {fmt(dest['loss'])}%),"
          f" but the destination's own replies show no queuing (Best"
          f" {fmt(dest['best'])}, Avg {fmt(dest['avg'])}, Wrst {fmt(dest['wrst'])},"
          f" StDev {fmt(dest['stdev'])}) and no jitter carries forward from hop"
          f" {start['hop']}: loss without queuing is not congestion; it points to"
          " ICMP rate-limiting or policing")
    else:
      verdict = "likely_real"
      reason = ("no clean hop before it to compare latency against"
                if usable and not clean else
                ("too few replies at the start hop to read latency"
                 if few_replies(start) else
                 "no Best / Wrst / StDev figures at the start hop to read latency")
                if not usable
                else "latency matches neither the congestion nor the steady pattern")
      if has_stats(dest):
        dest_txt = (f"; the destination shows jitter (StDev {fmt(dest['stdev'])},"
                    f" Avg {fmt(dest['avg'])} vs Best {fmt(dest['best'])}), so"
                    " queuing toward the destination can't be ruled out")
      else:
        dest_txt = "; the destination's latency can't be read either"
      rec["justification"].append(
          f"Loss persists from hop {start['hop']} ({fmt(real)}%), but {reason}"
          f" ({lat_txt}){dest_txt}")
    rec["verdict"] = verdict

    # Loss cause, read from latency at the start hop (the verdict doesn't
    # depend on it)
    where = ("the destination's access link or interface, or the destination"
             " host" if start is dest else
             f"hop {start['hop']} or the link before it")
    if congestion:
      rec["loss_cause"] = {
          "kind": "congestion",
          "text": (f"Congestion: latency queues up from hop {start['hop']}"
                   f" ({lat_txt}) and the queuing carries to the destination:"
                   " buffers fill, then drop packets")}
    elif not usable:
      rec["loss_cause"] = {
          "kind": "unknown",
          "text": (f"Unknown: {hop_ref(start)} has too few replies"
                   f" ({start['replies']}) to read its latency"
                   if few_replies(start) else
                   f"Unknown: {hop_ref(start)} has no Best / Wrst / StDev figures"
                   " in this trace, so its latency can't be read")}
    elif start["stdev"] < T["congestion_jitter_ms"]:
      rec["loss_cause"] = {
          "kind": "no_queuing",
          "text": (f"No queuing: latency at hop {start['hop']} is flat"
                   f" ({lat_txt}) yet packets are lost, the signature of a faulty"
                   f" fiber or interface (CRC / physical errors) on {where}")}
    else:
      after = [x for x in later if x is not start and has_stats(x)]
      if (after and slow_reply_jitter(start, after)
          and all(x["stdev"] < T["congestion_jitter_ms"] for x in after)):
        rec["loss_cause"] = {
            "kind": "no_queuing",
            "text": (f"No queuing: hop {start['hop']}'s jitter ({lat_txt}) is"
                     " the router's own slow replies (not carried forward), and"
                     f" latency from hop {after[0]['hop']} to the destination is"
                     f" flat (StDev at most {fmt(max(x['stdev'] for x in after))})"
                     " yet packets are lost, the signature of a faulty fiber or"
                     f" interface (CRC / physical errors) on {where}")}
      else:
        rec["loss_cause"] = {
            "kind": "unclear",
            "text": (f"Unclear: hop {start['hop']} shows jitter ({lat_txt}) but"
                     " it doesn't carry to the destination as congestion would;"
                     f" a faulty link on {where} is still possible")}

    # Evidence clarity (0..1): how far the trace sits from the rule's edge
    if congestion:
      c_jit = clip01((start["stdev"] - T["congestion_jitter_ms"]) / 15.0)
      c_carry = n_high / n_after if n_after else 1.0
      c_wb = clip01((wb_start / wb_clean - T["congestion_wb_factor"]) / 9.0)
      clarity = 0.3 + 0.7 * (c_jit + c_carry + c_wb) / 3
      why = (f"start-hop StDev {fmt(start['stdev'])} ms, jitter at"
             f" {n_high} of {n_after} later hops, Wrst-Best"
             f" {fmt(round(wb_start / wb_clean, 1))}x the clean hop")
    elif persistent:
      pct_min, min_lost = loss_threshold(snt)
      thr_eff = pct_min
      c_level = clip01((real - thr_eff) / max(thr_eff, 1.0))
      clarity = 0.6 + 0.4 * c_level
      why = (f"persistent loss {fmt(real)}% against a {fmt(thr_eff)}% threshold,"
             f" carried at {fmt(min(loss_levels))}-{fmt(max(loss_levels))}% to the"
             f" {'last row' if unreached else 'destination'}")
    elif filtering or (verdict == "likely_cosmetic"
                       and real >= T["icmp_filter_loss_pct"]):
      lvl = max(real, dest["loss"])
      clarity = 0.3 + 0.7 * clip01((lvl - 50.0) / 40.0)
      why = f"{fmt(lvl)}% loss, far beyond what a working path could carry"
    elif verdict == "likely_cosmetic" and steady and uniform and \
        issue != "last_hop_loss":
      allow = max(T["uniform_loss_spread_pct"], 100.0 / snt)
      clarity = 0.5 * quietness(dest) + 0.5 * clip01(1 - spread / allow)
      why = (f"loss spread {fmt(spread)} points across hops, destination"
             f" StDev {fmt(dest['stdev'])} ms")
    elif verdict == "likely_cosmetic":
      clarity = quietness(dest)
      why = (f"destination StDev {fmt(dest['stdev'])} ms (limit"
             f" {fmt(round(stable_limit(dest['avg']), 1))}), Avg-Best"
             f" {fmt(round(dest['avg'] - dest['best'], 1))} ms")
    else:  # likely_real: ambiguous by definition
      if has_stats(dest):
        clarity = 0.15 + 0.35 * clip01(
            (dest["stdev"] - stable_limit(dest["avg"])) / 10.0)
        why = (f"pattern ambiguous; destination StDev {fmt(dest['stdev'])} ms"
               " suggests some queuing")
      else:
        clarity = 0.1
        why = "pattern ambiguous and the destination's latency can't be read"
    rec["_clarity"] = (clarity, why)

    # Secondary: extra destination loss
    if issue != "last_hop_loss" and is_real_loss_level(dest["loss"] - real, snt):
      rec["secondary"].append(
          f"Destination loss {fmt(dest['loss'])}% exceeds the start hop's"
          f" persistent {fmt(real)}%: possible extra last hop loss")

    # Step 13: confidence
    conf = ceiling
    if verdict.startswith("likely"):
      conf = lower(conf)
    thin = (start["replies"] < T["thin_evidence_replies"]
            or dest["replies"] < T["thin_evidence_replies"])
    prev = [h for h in hops if h["hop"] < start["hop"]]
    if prev and prev[-1]["replies"] == 0:
      thin = True
      rec["secondary"].append(
          "Silent hops just before the start hop hide exactly where the loss"
          " begins")
    if thin:
      conf = lower(conf)

    # Guards against over-claiming from thin or truncated evidence
    if unreached and start is dest:
      # The last row is not the target: its loss can't be called last hop loss
      # (routers often rate-limit ICMP addressed to themselves).
      rec["issue_type"] = "destination_not_reached"
      rec["verdict"] = verdict = "inconclusive"
      rec["loss_cause"] = None
      rec["justification"] = [
          f"The trace stops at {hop_ref(dest)}, not at the target"
          f" {rec['destination']}: the destination was never reached, so the"
          f" {fmt(dest['loss'])}% loss at the last row ({dest['lost']} of"
          f" {dest['snt']} probes) can't be called last hop loss. A router that"
          " rate-limits or deprioritises ICMP addressed to itself looks the"
          " same, and nothing past this hop was measured",
          "Next steps, in order: (1) rerun over ICMP with more probes:"
          f" mtr {'-6 ' if ':' in (rec['destination'] or '') else ''}-rwzc 100"
          f" {rec['destination']}; (2) rerun with TCP / UDP probes"
          " (see the TCP command below); (3) if you have access to the"
          " destination, run an MTR from it back to the source to check the"
          " reverse path",
          f"Escalate to the operator of {hop_ref(dest)} only if the longer"
          " and TCP runs still fail at or after that hop; if they reach the"
          " target cleanly, the path is healthy and no escalation is needed"]
      rec["_clarity"] = (0.2, "the destination was not reached, so the loss"
                              " can't be placed")
      rec["confidence"] = "low"
      rec["human_review"] = True
      rec["_start"] = start   # lets _finish look up the operator to escalate to
      return
    if verdict == "real" and unreached:
      rec["verdict"] = verdict = "likely_real"
      rec["secondary"].append(
          "Verdict capped at likely_real: the trace never reached the target"
          f" {rec['destination']}, so loss carried to the last row may be ICMP"
          " policing there")
      conf = lower(conf)
    cause = rec.get("loss_cause") or {}
    if cause.get("kind") in ("no_queuing", "unclear") and \
        start["lost"] < T["min_lost_for_cause"]:
      rec["loss_cause"] = {
          "kind": "unknown",
          "text": (f"Unknown: only {start['lost']} probe(s) lost at"
                   f" {hop_ref(start)}, too few to attribute a physical fault;"
                   " ICMP rate-limiting, a control-plane drop or random loss"
                   " look the same")}
    rec["confidence"] = conf
    rec["_start"] = start

  # --------------------------------------------------------------- geography
  def _geography(self, rec, hops, resp, source, target):
    """Source / destination cities from hostnames near each end of the trace.

    Source side: the source name, else the first hop whose hostname names a
    city, used only if its Best is within geo_end_ms (close enough to be in
    the source's metro). Destination side: the target name, else the last
    hop whose hostname names a city (with enough replies to trust its Best),
    used only if its Best is no more than geo_end_ms below the destination's
    (a higher Best is just a slow reply).
    Only the nearest city-named hop counts: hops further in are not used,
    because MPLS tunnelling can give a far-away router the destination's RTT.
    Never guesses: if either end has no usable city, the check is reported
    as not possible.
    """
    near = T["geo_end_ms"]
    stats = [h for h in resp if h.get("best") is not None]

    def label(h, c):
      return f"hop {h['hop']} {h.get('hostname')}" if h else c

    src = dst = src_from = dst_from = None
    src_skip = dst_skip = None
    c = hostname_city(source)
    if c:
      src, src_from = c, f"source {source}"
    else:
      h = next((x for x in stats if hostname_city(x.get("hostname"))), None)
      if h and h["best"] <= near:
        src, src_from = hostname_city(h["hostname"]), label(h, None)
      elif h:
        src_skip = (f"the first city-named hop (hop {h['hop']},"
                    f" {hostname_city(h['hostname'])[0]}) has Best {fmt(h['best'])} ms,"
                    " too far from the source")
    c = hostname_city(target if not _valid_ip(target or "") else None)
    if c:
      dst, dst_from = c, f"destination {target}"
    elif stats:
      d_best = stats[-1]["best"]
      # A hop with fewer than min_replies_latency replies can't anchor the
      # destination's location: its Best is unreliable (a slow router reply can
      # look as far away as the destination)
      i = next((k for k in range(len(stats) - 1, -1, -1)
                if hostname_city(stats[k].get("hostname"))
                and stats[k]["replies"] >= T["min_replies_latency"]), None)
      h = stats[i] if i is not None else None
      # Lowest Best from that hop to the destination: a slow-reply hop can't
      # pass for a hop near the destination when later hops answer faster.
      low = min(x["best"] for x in stats[i:]) if h else None
      if h and low >= d_best - near:
        dst, dst_from = hostname_city(h["hostname"]), label(h, None)
      elif h:
        dst_skip = (f"the last city-named hop (hop {h['hop']},"
                    f" {hostname_city(h['hostname'])[0]}) has Best {fmt(low)} ms"
                    f" (lowest from there on) vs the destination's {fmt(d_best)}"
                    " ms, too far from the destination")
    lookup_failed = False
    # No city for the destination (none in the hostnames, or the nearest named
    # hop isn't near it): locate the destination IP instead (live lookup).
    if not dst and self.lookup.enabled and _valid_ip(target or "") and \
        is_public_ip(target):
      g = self.lookup.ip_geo(target)
      if g:
        dst, dst_from = g, f"IP geolocation of {target}"
        dst_skip = None
      elif self.lookup.geo_failed:
        lookup_failed = True
    route = []
    for city in ([src] if src and src_from.startswith("source ") else []) + [
        hostname_city(h.get("hostname")) for h in hops] + (
        [dst] if dst and dst_from.startswith("destination ") else []):
      if city and (not route or route[-1] != city[0]):
        route.append(city[0])
    geo = {"src_city": src[0] if src else None, "dst_city": dst[0] if dst else None,
           "src_from": src_from, "dst_from": dst_from, "route": route,
           "distance_km": None, "expected_rtt_ms": None,
           "lookup_failed": lookup_failed}
    if src and dst:
      km = int(round(distance_km(src, dst)))
      exp = round(km / 100.0 * T["geo_detour_factor"] + T["geo_overhead_ms"], 1)
      geo.update(distance_km=km, expected_rtt_ms=exp)
      geo["text"] = (
          f"Source near {src[0]} ({src_from}), destination near {dst[0]}"
          f" ({dst_from}): ~{km:,} km, so the RTT should be at most ~{fmt(exp)} ms"
          f" ({km:,} km / 100 x {fmt(T['geo_detour_factor'])}"
          f" + {fmt(T['geo_overhead_ms'])} ms). Cities are read from hostnames,"
          " which can be outdated: confirm with BGP / looking-glass data"
          + ("; the destination's location comes from IP geolocation, which can"
             " be inaccurate (anycast or re-assigned ranges)"
             if dst_from.startswith("IP geolocation") else ""))
    else:
      missing = [w for w, c in (("source", src), ("destination", dst)) if not c]
      where = {
          "source": src_skip or "no hostname contains a city name",
          "destination": dst_skip or "no hostname contains a city name"}
      geo["text"] = (
          "Detour check not possible: no usable city for the "
          + " or the ".join(f"{w} ({where[w]})" for w in missing)
          + (f"; found {src[0]} at the source end" if src else "")
          + (f"; found {dst[0]} at the destination end" if dst else "")
          + ". Path-length latency can't be judged without an expected RTT"
          " (--path-rtt-limit or an expected_rtt_ms column)")
    if len(route) > 1:
      geo["text"] += ". Route: " + " → ".join(route)
    return geo

  @staticmethod
  def _jump_note(hops, h, jump_ms, end_best=None):
    """Name the nearest city-named hops around hop h and judge the jump.

    Returns (text, too_big). The pair is the last named hop before h and the
    first named hop at or after h; the allowed RTT for their distance is
    km / 100 (fibre speed, minimum) up to the same formula as the end-to-end
    limit. Returns ("", False) when either side has no named hop.
    """
    def named(x):
      return hostname_city(x.get("hostname"))
    before = [x for x in hops if x["hop"] < h["hop"] and named(x)]
    after = [x for x in hops if x["hop"] >= h["hop"] and named(x)]
    if not before or not after:
      return "", False
    a, b = before[-1], after[0]
    ca, cb = named(a), named(b)
    # Judge the distance between these two cities with the RTT these two hops
    # add between them, not the jump from the last hop with full stats (which
    # can sit earlier and add a leg the distance doesn't cover).
    # end_best is the hop's persistent Best (not inflated by slow replies).
    # The level is really reached at the first hop at or after h whose own
    # Best equals it: judge the distance to that hop's city, when it has one.
    if end_best is not None and a.get("best") is not None and a["replies"] > 0:
      src = next((x for x in hops if x["hop"] >= h["hop"] and has_stats(x)
                  and x["best"] <= end_best + 1e-9), None)
      if src is not None and named(src):
        b, cb = src, named(src)
      if b is src or b is h:
        jump_ms = end_best - a["best"]
    km = distance_km(ca, cb)
    lo = km / 100.0
    hi = lo * T["geo_detour_factor"] + T["geo_overhead_ms"]
    shown = int(round(km, -2)) if km >= 1000 else int(round(km))
    text = (f"{ca[0]} (hop {a['hop']}) → {cb[0]} (hop {b['hop']}),"
            f" ~{shown:,} km")
    if km >= 5000:
      text += ": intercontinental link"
    rng = f"~{lo:.0f}–{hi:.0f} ms"
    if km < 100:
      # Same city on both sides: the city code is probably just a router name
      # on a longer link, so the distance can't judge the jump
      return (f"{text}; +{fmt(round(jump_ms))} ms not judged: both ends carry"
              " the same city code, which may only be a router name on a longer"
              " link"), False
    if jump_ms > hi:
      return (f"{text}; +{fmt(round(jump_ms))} ms is too big for this jump:"
              f" that distance allows only {rng}, so there is a detour inside"
              " the path"), True
    return (f"{text}; +{fmt(round(jump_ms))} ms is within the {rng} that"
            " distance allows"), False

  # --------------------------------------------------------- latency (11)
  def _latency(self, rec, resp, path_limit, limit_why="", hops=None):
    # Persistence is judged to the destination. A destination with 1-2 replies
    # normally has its latency ignored; if those replies agree with each other
    # they still count towards "does it persist". If they can't be trusted,
    # persistence is unverified and the finding is capped at "likely".
    last = hops[-1] if hops else None
    dest_few = None
    unverified = False
    if last and last["replies"] > 0 and not has_stats(last):
      if all(last.get(k) is not None for k in ("avg", "best", "wrst")) and \
          last["wrst"] - last["best"] < T["high_stdev_ms"]:
        dest_few = last
      else:
        unverified = True
    lat = self._latency_core(rec, resp, path_limit, limit_why, hops, dest_few)
    if lat and unverified and lat["verdict"] == "real":
      lat["verdict"] = "likely_real"
      lat["justification"] += (
          f"; the destination (hop {last['hop']}) has only {last['replies']}"
          " replies, too few to confirm the latency persists there, so this"
          " is less certain")
    return lat

  def _latency_core(self, rec, resp, path_limit, limit_why, hops, dest_few):
    stats, dest_copy = [], None
    for h in resp:
      if has_stats(h):
        stats.append(h)
      elif h is dest_few:
        dest_copy = dict(h, stdev=h["stdev"] if h.get("stdev") is not None
                         else (h["wrst"] - h["best"]) / 4.0)
        stats.append(dest_copy)
    if not stats:
      return None
    for i, h in enumerate(stats):
      h["A"] = min(x["avg"] for x in stats[i:])
      h["B"] = min(x["best"] for x in stats[i:])
    # base: the comparison point. "avg"/"best" are what the test uses (the
    # level that persists from that hop on); "raw_*" are the hop's own
    # figures, which is what the report quotes.
    base = {"hop": 0, "avg": 0.0, "best": 0.0, "raw_avg": 0.0, "raw_best": 0.0}

    def frm(b):
      return ("the source" if b["hop"] == 0 else
              f"hop {b['hop']} (Avg {fmt(b['raw_avg'])}, Best {fmt(b['raw_best'])})")

    def persists(h):
      return (f"at least Avg {fmt(h['A'])}, Best {fmt(h['B'])} ms at every hop"
              " from here to the destination")

    def jump(h, ms):
      text, big = (self._jump_note(hops, h, ms, end_best=h["B"])
                   if hops else ("", False))
      return (f"Hop {h['hop']}: {text}. " if text else ""), big

    detour = None    # first single jump larger than its own distance allows
    for i, h in enumerate(stats):
      if h is dest_copy:
        continue                   # counts for persistence only, never starts an issue
      if slow_reply_jitter(h, stats[i + 1:]) and not best_step_persists(stats, i):
        # Its Avg is inflated by slow replies: it can't start a latency issue
        # (and isn't a clean comparison point either). A hop whose Best steps
        # up and stays up is a real step even when it is jittery.
        continue
      rise = h["A"] - base["avg"]
      thr = max(T["latency_ms"], T["latency_frac"] * base["avg"])
      if rise >= thr:
        best_rise = h["B"] - base["best"]
        later = stats[i:]
        if best_rise >= T["path_best_share"] * rise:
          jtext, jbig = jump(h, best_rise)
          if path_limit and h["B"] > path_limit:
            margin = (h["B"] - path_limit) / path_limit
            doubt = []
            if margin < T["path_margin_frac"]:
              doubt.append(f"Best is only {fmt(round(margin * 100))}% over the"
                           " limit")
            if "IP geolocation" in limit_why:
              doubt.append("the destination's location comes from IP"
                           " geolocation, which can be inaccurate")
            return self._lat_issue(
                "path_length", "likely_real" if doubt else "real", h,
                jtext +
                f"Hop {h['hop']}: Best {fmt(h['best'])} ms, up from {frm(base)},"
                f" and the rise persists ({persists(h)}), above the"
                f" {fmt(path_limit)} ms the distance allows{limit_why}: traffic"
                " takes a long detour (suboptimal routing)"
                + ("; less certain because " + " and ".join(doubt) if doubt else ""),
                (0.4 + 0.6 * clip01((h["B"] - path_limit) / path_limit),
                 f"persistent Best {fmt(h['B'])} ms against a"
                 f" {fmt(path_limit)} ms limit"))
          note_at = len(rec["secondary"])
          rec["secondary"].append(
              jtext +
              f"Hop {h['hop']}: Avg {fmt(h['avg'])}, Best {fmt(h['best'])} ms, up"
              f" from {frm(base)}, and Best rises with Avg ({persists(h)}):"
              + (" this single jump is larger than its own distance allows (a"
                 " detour inside the path), even though the end-to-end RTT is"
                 f" within the {fmt(path_limit)} ms the distance allows{limit_why}"
                 if jbig and path_limit else
                 " this single jump is larger than its own distance allows (a"
                 " detour inside the path)" if jbig else
                 f" added distance, within the {fmt(path_limit)} ms the distance"
                 f" allows{limit_why}" if path_limit else
                 " added distance, normal unless Best exceeds the expected RTT"
                 " for the geography (~1 ms per 100 km)"))
          if jbig and detour is None:
            detour = (note_at, self._lat_issue(
                "detour", "likely_real", h,
                rec["secondary"][note_at]
                + "; city names come from hostnames, which can be outdated",
                (0.5, f"a +{fmt(round(best_rise))} ms jump larger than its"
                      " distance allows, persisting to the destination")))
          base = {"hop": h["hop"], "avg": h["A"], "best": h["B"],
                  "raw_avg": h["avg"], "raw_best": h["best"]}
          continue
        j_ok, j_high, j_after = jitter_carries(h, later, later[-1])
        jitter = h["stdev"] >= T["congestion_jitter_ms"] and j_ok
        c_rise = clip01((rise / thr - 1) / 2.0)
        c_jit = j_high / j_after if j_after else (1.0 if jitter else 0.0)
        lat_clarity = ((0.3 if jitter else 0.1) + 0.6 * (c_rise + c_jit) / 2,
                       f"Avg rise {fmt(round(rise, 1))} ms against a"
                       f" {fmt(round(thr, 1))} ms threshold, jitter at {j_high} of"
                       f" {j_after} later hops")
        kind = "congestion" if any(x["loss"] > 0 for x in later) else "bufferbloat"
        return self._lat_issue(
            "queuing", "real" if jitter else "likely_real", h,
            f"Hop {h['hop']}: Avg {fmt(h['avg'])}, Best {fmt(h['best'])} ms, up"
            f" from {frm(base)}; Avg stays raised ({persists(h)}) while Best"
            f" barely moves: extra time is spent in queues ({kind})"
            + ("" if jitter else "; jitter does not persist at most later"
               " hops, so this is less certain"), lat_clarity)
      if h["stdev"] <= stable_limit(h["avg"]):
        base = {"hop": h["hop"], "avg": h["avg"], "best": h["best"],
                "raw_avg": h["avg"], "raw_best": h["best"]}
    if detour:
      # No stronger latency issue: report the detour itself (at the top, not
      # as a note at the bottom)
      rec["secondary"].pop(detour[0])
      return detour[1]
    return None

  def _lat_issue(self, kind, verdict, h, text, clarity=(0.5, "")):
    return {"type": kind, "verdict": verdict, "start_hop": self._hop_brief(h),
            "justification": text, "_hop": h, "_clarity": clarity}

  # ------------------------------------------------------ cosmetic notes
  def _loss_cosmetic_notes(self, rec, resp, start, snt):
    for i, h in enumerate(resp):
      if h["loss"] <= 0 or (start and h["hop"] >= start["hop"]):
        continue
      if not is_real_loss_level(h["loss"], snt):
        rec["cosmetic"].append(
            f"Hop {h['hop']} ({h['ip'] or h.get('hostname') or '???'}): {fmt(h['loss'])}% loss ="
            f" {h['lost']} of {h['snt']} probes, not above the real-loss threshold")
        continue
      drop = next((x for x in resp[i + 1:] if x["loss"] < h["loss"]), None)
      if drop:
        rec["cosmetic"].append(
            f"Hop {h['hop']} ({h['ip'] or h.get('hostname') or '???'}): {fmt(h['loss'])}% loss does"
            f" not carry forward; hop {drop['hop']} shows {fmt(drop['loss'])}%"
            " (ICMP rate-limiting at that hop)")

  def _latency_cosmetic_notes(self, rec, resp):
    stats = [h for h in resp if has_stats(h)]
    for h in resp:
      if 0 < h["replies"] < T["min_replies_latency"]:
        rec["cosmetic"].append(
            f"Hop {h['hop']} ({h['ip'] or h.get('hostname') or '???'}): only {h['replies']}"
            " replies, latency figures ignored")
    for i, h in enumerate(stats[:-1]):
      nxt = stats[i + 1]
      notes = []
      # Jitter at this hop that a later hop doesn't share is the router's own
      # slow replies (same absolute limit as the congestion test).
      calm = next((x for x in stats[i + 1:]
                   if x["stdev"] <= stable_limit(x["avg"])), None)
      if h["stdev"] >= T["congestion_jitter_ms"] and calm and \
          not best_step_persists(stats, i):
        notes.append(
            f"StDev {fmt(h['stdev'])} / Wrst {fmt(h['wrst'])} not carried"
            f" forward (hop {calm['hop']} StDev {fmt(calm['stdev'])})")
      if h["best"] - nxt["best"] > T["noise_floor_ms"]:
        notes.append(
            f"Best {fmt(h['best'])} is higher than hop {nxt['hop']}'s Best"
            f" {fmt(nxt['best'])}")
      if notes:
        rec["cosmetic"].append(
            f"Hop {h['hop']} ({h['ip'] or h.get('hostname') or '???'}): " + "; ".join(notes)
            + ": router slow to reply to probes, not a real delay")

  # ----------------------------------------------------- loop hint (3b)
  def _loop_hint(self, rec, hops, target_ip):
    """Secondary finding: a run of 3+ distinct addresses that reappears in
    the same order later in the trace with other rows in between (not a
    back-to-back cycle). Suggests a loop or a hairpin; never the main label."""
    seq = [h["ip"] if h["replies"] > 0 else None for h in hops]
    n = len(seq)
    if target_ip and any(hop_matches(h, target_ip) and h["replies"] > 0 for h in hops):
      return
    for length in range(min(6, n // 2), 2, -1):
      for i in range(0, n - 2 * length + 1):
        pat = seq[i:i + length]
        if None in pat or len(set(pat)) < length:
          continue
        for j in range(i + length + 1, n - length + 1):
          if seq[j:j + length] != pat:
            continue
          between = [h for h in hops[i + length:j]]
          others = sorted({h["ip"] for h in between if h["replies"] > 0
                           and h["ip"] not in pat})
          silent = sum(1 for h in between if h["replies"] == 0)
          gap = (f"{len(between)} row(s) in between"
                 + (f" ({silent} silent" + (f", answering: {', '.join(others)}"
                                            if others else "") + ")"
                    if silent or others else ""))
          text = (
              f"addresses {', '.join(pat)}"
              f" (hops {hops[i]['hop']}-{hops[i + length - 1]['hop']}) appear"
              f" again in the same order at hops {hops[j]['hop']}-"
              f"{hops[j + length - 1]['hop']}, with {gap}. The path may be"
              " circling back through the same routers, or leaving and"
              " returning through them; this is not a clean back-to-back"
              " cycle, so it is not confirmed. Check the routing between"
              f" hop {hops[i + length - 1]['hop']} and hop {hops[j]['hop']}"
              " with the operator of those routers")
          rec["secondary_verdict"] = {
              "label": "Suspected Routing Loop / Hairpin",
              "verdict": "likely_real", "confidence": "low", "text": text}
          rec["human_review"] = True
          return

  # ---------------------------------------------------------- loop (3)
  def _routing_loop(self, rec, hops, target_ip, ceiling):
    seq = [h["ip"] if h["replies"] > 0 else None for h in hops]
    n, reps_needed = len(seq), T["loop_min_repeats"]
    if target_ip and any(hop_matches(h, target_ip) and h["replies"] > 0 for h in hops):
      return False
    for length in range(2, 5):
      for i in range(0, n - length * reps_needed + 1):
        pat = seq[i:i + length]
        if None in pat or len(set(pat)) < length:
          continue
        # Silent rows (???) inside the cycle are unanswered probes: they
        # match any address. A block counts as a repeat when at least one of
        # its rows answers with the pattern's address.
        reps, j, end = 1, i + length, i + length
        while j + length <= n:
          blk = seq[j:j + length]
          if not all(ip is None or ip == p for ip, p in zip(blk, pat)):
            break
          if any(ip is not None for ip in blk):
            reps, end = reps + 1, j + length
          j += length
        if reps < reps_needed:
          continue
        # Every address of the cycle must reappear (one address seen again
        # after silence isn't a loop), and a 2-repeat loop needs its second
        # cycle fully answered.
        seen = seq[i:end]
        if any(seen.count(p) < 2 for p in pat):
          continue
        if reps < T["loop_real_repeats"] and None in seq[i + length:i + 2 * length]:
          continue
        if not all(ip is None or ip in pat for ip in seq[end:]):
          continue  # path continues past the cycle: not a loop
        while end > i and seq[end - 1] is None:
          end -= 1
        loop_hops = [hops[i + k] for k in range(length)]
        firm = reps >= T["loop_real_repeats"]
        rec.update(issue_type="routing_loop",
                   verdict="real" if firm else "likely_real",
                   confidence=ceiling if firm else lower(ceiling),
                   start_hop=self._hop_brief(hops[i]))
        if not firm:
          rec["human_review"] = True
        rec["loop_addresses"] = pat
        rec["_clarity"] = ((0.5 + 0.5 * clip01((reps - 3) / 6.0)) if firm else 0.3,
                           f"the cycle repeats {reps} times")
        rec["_loop_hops"] = loop_hops
        gaps = sum(1 for ip in seq[i:end] if ip is None)
        first, last = hops[i], hops[end - 1]
        rtt = (f"RTT climbs from {fmt(first['avg'])} to {fmt(last['avg'])} ms as"
               " each lap adds hops"
               if last["avg"] - first["avg"] > T["latency_ms"] else
               f"RTT stays about flat ({fmt(first['avg'])} to {fmt(last['avg'])}"
               " ms): the looping routers are close together, so each lap adds"
               " little delay")
        rec["justification"] += [
            f"Addresses {', '.join(pat)} repeat in a fixed cycle {reps} times"
            f" from hop {first['hop']} to hop {last['hop']}"
            + (f" ({gaps} silent row(s) in between are unanswered probes from the"
               " same routers)" if gaps else ""),
            "The destination never appears: traffic circles until its TTL"
            " runs out",
            rtt,
        ]
        if not firm:
          rec["justification"].append(
              f"Only {reps} repeats (3 or more confirm a loop), but nothing"
              " except silence or the looping addresses follows: likely a loop"
              " whose routers stop answering")
        rec["secondary"].append(
            "Loops can be transient while routing reconverges; a single trace"
            " can't show whether it persists")
        return True
    return False

  # ----------------------------------------------------- blackhole (4)
  def _blackhole(self, rec, hops, target_ip, ceiling):
    last = hops[-1]
    if last["replies"] > 0:
      return False
    if target_ip and any(hop_matches(h, target_ip) and h["replies"] > 0 for h in hops):
      return False
    resp = [h for h in hops if h["replies"] > 0]
    if not resp:
      rec.update(issue_type="routing_blackhole", verdict="likely_real",
                 confidence="low", real_loss_pct=100.0, human_review=True)
      rec["_clarity"] = (0.2, "no hop answered at all")
      rec["justification"].append(
          "No hop answered any probe, including hop 1: traffic is not leaving"
          " the source, or the source blocks ICMP")
      return True
    n = resp[-1]
    silent = [h for h in hops if h["hop"] > n["hop"]]
    rec["start_hop"] = self._hop_brief(n)
    rec["real_loss_pct"] = 100.0
    rec["_start"] = n
    rec["justification"] += [
        f"Path answers up to {hop_ref(n)} ({fmt(n['loss'])}% loss), then"
        + (f" hop {silent[0]['hop']} answers" if len(silent) == 1 else
           f" hops {silent[0]['hop']}-{silent[-1]['hop']} answer")
        + " no probes at all",
        "The destination never replies and the trace runs to its last hop",
    ]
    n_info = self._attribute(hops, n)
    t_asn = (self.lookup.ip_asn(target_ip)
             if target_ip and self.lookup.enabled else None)
    n_asn = n_info.get("asn")
    if n_asn and t_asn and n_asn == t_asn:
      rec.update(issue_type="blackhole_or_icmp_blocking",
                 verdict="likely_cosmetic", confidence="low", human_review=True)
      rec["justification"].append(
          f"The last responding hop is already in the target's network"
          f" (AS{t_asn}): the destination network may simply block ICMP")
    elif n_asn and t_asn:
      rec.update(issue_type="routing_blackhole", verdict="real",
                 confidence=ceiling)
      rec["justification"].append(
          f"Silence starts outside the destination's network (last hop AS{n_asn},"
          f" target AS{t_asn}), so ICMP blocking at the destination can't"
          " explain it")
    else:
      rec.update(issue_type="routing_blackhole", verdict="likely_real",
                 confidence=lower(ceiling))
      rec["justification"].append(
          "Could not compare the last responding hop's ASN with the target's"
          " (target or ASN unknown), so ICMP blocking at the destination can't"
          " be ruled out")
    hint = transit_hint(n.get("hostname"))
    if hint and n_asn not in hint[2] and t_asn not in hint[2]:
      self._transit_handoff(rec, n, silent, hint)
    refused = next((h for h in silent if h.get("unreachable")), None)
    if refused:
      self._unreachable(rec, n, refused, ceiling)
    rec["_clarity"] = {
        "real": (0.5 + 0.5 * clip01(len(silent) / 5.0),
                 f"{len(silent)} silent hop(s) after the last answer, and the"
                 " silence starts outside the target's network"),
        "likely_cosmetic": (0.2, "the silence starts inside the target's"
                            " network, so ICMP blocking is just as likely"),
    }.get(rec["verdict"], (0.3, "the target's network couldn't be compared"))
    if refused:
      rec["_clarity"] = (0.8, f"hop {refused['hop']} reported"
                         f" '{refused['unreachable']}': an explicit refusal,"
                         " not mere silence")
    elif rec.get("_handoff"):
      rec["_clarity"] = (0.5, "the break is at the handoff to the transit"
                         " provider named by the hostname, but ICMP filtering"
                         " is not ruled out")
    if rec["confidence"] == "low":
      rec["human_review"] = True
    if t_asn and t_asn not in AKAMAI_ASNS and not refused:
      uplink = n_asn or n.get("asn")
      if uplink:
        uplink_txt = f"AS{uplink}"
      else:
        # Hop's ASN unannounced: use its registry organisation, and treat it as
        # the destination's AS when the organisation names match
        org = n_info.get("org")
        t_org = self.lookup.asn_name(t_asn) if org else None
        words = re.findall(r"[a-z0-9]+", (org or "").lower())
        if words and t_org and words[0] in t_org.lower():
          uplink_txt = (f"AS{t_asn} (inferred: hop's registry organisation"
                        f" {org} matches the destination's AS{t_asn})")
        elif org:
          uplink_txt = f"{org} (ASN not published)"
        else:
          uplink_txt = "unknown"
      text = ("Origin-firewall caveat: most origin IPs are protected by firewalls"
              " that filter ICMP, TCP or UDP probes from external networks, so"
              " 100% loss at the last hop does not necessarily indicate actual"
              " packet loss or an unreachable destination; the firewall may"
              " simply be blocking the probes. Verify connectivity up to the"
              " origin IP's uplink ASN to help determine whether the issue is"
              " somewhere in the network path. Uplink ASN: "
              f"{uplink_txt} (last responding {hop_ref(n)});"
              f" the origin IP {target_ip} is in AS{t_asn}.")
      rec["origin_firewall_caveat"] = text
      rec["secondary"].append(text)
    return True

  def _unreachable(self, rec, n, refused, ceiling):
    """A hop printed '(no route to host)' (or similar): the router before it
    refused the probe because it has no route onward. That is a routing
    blackhole, not ICMP silence, so it is real."""
    why = refused["unreachable"]
    rec.update(issue_type="routing_blackhole", verdict="real",
               confidence=ceiling, human_review=ceiling == "low")
    rec["justification"] = [
        j for j in rec["justification"]
        if not j.startswith(("The last responding hop is already",
                             "Could not compare", "Silence starts outside"))]
    rec["justification"].append(
        f"Hop {refused['hop']} reported '{why}': the probe was refused, not"
        f" ignored, so the router at {hop_ref(n)} (the last hop that answered)"
        " has no route onward. ICMP blocking at the destination does not"
        " produce this")
    rec["unreachable"] = {"hop": refused["hop"], "reason": why,
                          "last_answering_hop": n["hop"]}
    rec["_refused"] = True

  def _transit_handoff(self, rec, n, silent, hint):
    """The last answering hop is an interface facing a transit provider (its
    hostname says so) and everything after it is silent: the break is at the
    handoff, so blame the provider, not ICMP blocking at the destination."""
    _, name, asns = hint
    rec.update(issue_type="routing_blackhole", verdict="likely_real",
               confidence="low", human_review=True)
    first = silent[0]["hop"]
    rec["justification"] = [
        j for j in rec["justification"]
        if not j.startswith(("The last responding hop is already",
                             "Could not compare"))]
    rec["justification"].append(
        f"{hop_ref(n)}'s hostname names {name} as its neighbour: it is the"
        f" handoff to the transit provider, and hop {first} (the provider's"
        " side) and everything after it answers no probes, so the silence"
        f" points to {name}, not to ICMP blocking at the destination. Confirm"
        " with the TCP trace or ping below: ICMP filtering is not ruled out")
    rec["_handoff"] = True
    asn = asns[0]
    info = {"ip": None, "asn": asn, "org": name, "escalation_email": None,
            "email_source": "lookups disabled" if not self.lookup.enabled else "not found",
            "note": (f"Hop {first} is silent; it is presumed to be {name}'s router"
                     f" (named by hop {n['hop']}'s hostname). Candidate ASNs: "
                     + ", ".join(f"AS{a}" for a in asns))}
    if self.lookup.enabled:
      got = self.lookup.network_info(None, asn)
      info.update({k: got[k] for k in ("org", "escalation_email", "email_source")})
      info["org"] = info["org"] or name
    info["provider"] = name
    info["presumed_hop"] = first
    info["last_answering_hop"] = n["hop"]
    rec["_responsible"] = info
    rec["_interconnect"] = {
        "kind": "akamai_to_external",
        "text": (f"Hop {n['hop']} is the last answering hop and faces {name}:"
                 f" the break is at the handoff to {name}. Escalate to"
                 f" {name}" + (f" ({info['escalation_email']})"
                               if info["escalation_email"] else "")
                 + " and involve the peering / transit team of the source"
                 " network")}

  # ----------------------------------------------------- attribution (12)
  def _hop_brief(self, h):
    return {"hop": h["hop"], "ip": h["ip"], "hostname": h["hostname"],
            "asn": h["asn"]}

  def _attribute(self, hops, h):
    ip, resolved = h["ip"], False
    decoded = None
    if not ip and h.get("hostname"):     # hop printed as a hostname only
      dec = decode_v6_hostname(h["hostname"])
      if dec:
        ip = decoded = dec[0]
      else:
        ip = self.lookup.resolve(h["hostname"])
        resolved = bool(ip)
    if is_public_ip(ip):
      info = self.lookup.network_info(ip, h["asn"])
      if info.get("asn") or not self.lookup.enabled:
        info["note"] = (
            f"Hop {h['hop']}'s network was read from the IPv6 prefix encoded in"
            f" its hostname {h['hostname']} ({decoded})" if decoded else
            f"Hop {h['hop']}'s hostname {h['hostname']} was truncated by mtr;"
            f" completed to {self.lookup.completed[h['hostname']]} and resolved"
            f" to {ip} (inferred: run mtr with -w or -n to confirm)"
            if resolved and h["hostname"] in self.lookup.completed else
            f"Hop {h['hop']}'s IP {ip} was resolved from its hostname"
            f" {h['hostname']}" if resolved else None)
        return info
    if not ip and h.get("hostname") and self.lookup.enabled:
      # forward lookups failed: infer the network from the hostname's domain
      name, dom = self.lookup.hostname_domain(h["hostname"])
      asn = h["asn"] or (self.lookup.DOMAIN_ASN.get(dom) if dom else None)
      if asn:
        info = self.lookup.network_info(None, asn)
        how = "from the trace" if h["asn"] else f"from its domain {dom}"
      elif dom:
        f, fs, a, as_, org = self.lookup.rdap_contact("domain", dom)
        info = {"ip": None, "asn": None, "org": org,
                "escalation_email": f or a,
                "email_source": fs or (as_ and f"{as_}; abuse mailbox only"),
                "abuse_email": a}
        how = f"RDAP record of {dom}"
      else:
        info = None
      if info and (info.get("asn") or info.get("escalation_email")):
        shown = f" (completed to {name})" if name != h["hostname"] else ""
        info["note"] = (
            f"Hop {h['hop']} has no IP and its hostname {h['hostname']}"
            f"{shown} does not resolve: network inferred {how} (run mtr with"
            " -w or -n to confirm)")
        return info
      return {"ip": h["ip"], "asn": None,
              "org": "Source's local network (LAN / Wi-Fi / gateway)",
              "escalation_email": None, "email_source": "local network",
              "note": "Hop 1 is the source's own private gateway: check Wi-Fi,"
                      " cabling, duplex settings and gateway CPU or bandwidth"}
    # Private, unannounced or ??? -> nearest public hops either side
    idx = hops.index(h)
    before = next((x for x in reversed(hops[:idx])
                   if x["replies"] > 0 and is_public_ip(x["ip"])), None)
    after = next((x for x in hops[idx + 1:]
                  if x["replies"] > 0 and is_public_ip(x["ip"])), None)
    infos = [self.lookup.network_info(x["ip"], x["asn"]) for x in (before, after) if x]
    kind = ("private" if h["ip"] and not is_public_ip(h["ip"]) else
            "hostname-only" if h.get("hostname") else "unannounced or silent")
    if not infos:
      return {"ip": h["ip"], "asn": None, "org": None, "escalation_email": None,
              "email_source": "not found",
              "note": f"Hop {h['hop']} is {kind} and has no public neighbours"}
    primary = infos[-1]
    out = dict(primary)
    out["ip"] = h["ip"]
    names = " / ".join(
        f"{('hop ' + str(x['hop']))} AS{i.get('asn') or '?'} {i.get('org') or ''}".strip()
        for x, i in zip([b for b in (before, after) if b], infos))
    out["note"] = (f"Hop {h['hop']} ({h['ip'] or h.get('hostname') or '???'}) is a {kind} hop with"
                   f" no useful whois; attributed to the nearest public hops"
                   f" ({names})")
    if len(infos) == 2 and infos[0].get("asn") != infos[1].get("asn"):
      out["alternate"] = infos[0]
    return out

  def _network_text(self, info):
    if not info:
      return None
    parts = []
    if info.get("asn"):
      parts.append(f"AS{info['asn']}")
    if info.get("org") and info.get("org") != f"AS{info.get('asn')}":
      parts.append(info["org"])
    return " ".join(parts) or "unknown network"

  @staticmethod
  def _is_own(info):
    if not info:
      return False
    try:
      if info.get("asn") is not None and int(info["asn"]) in OWN_ASNS:
        return True
    except (TypeError, ValueError):
      pass
    return OWN_NAME.lower() in (info.get("org") or "").lower()

  def _interconnect(self, s_hop, s_info, p_hop, p_info):
    """Option 4: does the start hop sit on (or inside) Akamai's network?"""
    s_own, p_own = self._is_own(s_info), self._is_own(p_info)
    s_net = self._network_text(s_info)
    if s_info and not s_own and s_info.get("asn") and s_info.get("ip"):
      c_asn, c_prefix = self.lookup.covering_owner(s_info["ip"])
      if c_asn in OWN_ASNS:
        email = s_info.get("escalation_email")
        return {
            "kind": "akamai_cluster_in_host_isp",
            "text": (f"Hop {s_hop['hop']} sits in Akamai-allocated space"
                     f" ({c_prefix}, AS{c_asn}) but its prefix is announced by"
                     f" {s_net}: this looks like an Akamai cluster deployed"
                     f" inside that network. If re-runs warrant escalation,"
                     f" involve Akamai's network / deployment team first, and"
                     f" {s_net}" + (f" ({email})" if email else "")
                     + " for its side")}
    gap = bool(p_hop) and s_hop["hop"] - p_hop["hop"] > 1
    if p_info and p_own and not s_own and s_info.get("asn") and gap:
      email = s_info.get("escalation_email")
      return {
          "kind": "akamai_to_external_gap",
          "text": (f"Hop {s_hop['hop']} ({s_net}) is the first hop that answers"
                   f" after Akamai's network (hop {p_hop['hop']},"
                   f" {self._network_text(p_info)}), but hops"
                   f" {p_hop['hop'] + 1}-{s_hop['hop'] - 1} are silent, so the"
                   " handoff to it could be anywhere in that range and the"
                   " interconnect can't be pinned down. Escalate to"
                   f" {s_net}" + (f" ({email})" if email else "")
                   + " and involve Akamai's network / peering team")}
    if p_info and p_own and not s_own and s_info.get("asn"):
      email = s_info.get("escalation_email")
      return {
          "kind": "akamai_to_external",
          "text": (f"Hop {s_hop['hop']} ({s_net}) is the first hop after Akamai's"
                   f" network (hop {p_hop['hop']}, {self._network_text(p_info)}):"
                   " the fault may be on the Akamai interconnect (PNI / IX link)"
                   f" itself. Escalate to {s_net}"
                   + (f" ({email})" if email else "")
                   + " and involve Akamai's network / peering team")}
    if p_info and s_own and not p_own and p_info.get("asn") and gap:
      email = p_info.get("escalation_email")
      p_net = self._network_text(p_info)
      return {
          "kind": "external_to_akamai_gap",
          "text": (f"Hop {s_hop['hop']} ({s_net}) is the first Akamai hop that"
                   f" answers after {p_net} (hop {p_hop['hop']}), but hops"
                   f" {p_hop['hop'] + 1}-{s_hop['hop'] - 1} are silent, so the"
                   " handoff could be anywhere in that range. Involve Akamai's"
                   f" network / peering team, and {p_net}"
                   + (f" ({email})" if email else "") + " for their side")}
    if p_info and s_own and not p_own and p_info.get("asn"):
      email = p_info.get("escalation_email")
      p_net = self._network_text(p_info)
      return {
          "kind": "external_to_akamai",
          "text": (f"Hop {s_hop['hop']} ({s_net}) is the first Akamai hop after"
                   f" {p_net} (hop {p_hop['hop']}): the fault may be on the"
                   " interconnect or inside Akamai's network. Involve Akamai's"
                   f" network / peering team, and {p_net}"
                   + (f" ({email})" if email else "") + " for their side")}
    if s_own and (p_info is None or p_own):
      return {
          "kind": "inside_akamai",
          "text": (f"Hop {s_hop['hop']} ({s_net}) is inside Akamai's network:"
                   " escalate to Akamai's network team, not an external network")}
    return None

  # ------------------------------------------------------------- finish
  def _finish(self, rec, hops=None):
    hops = hops or []
    issue, verdict = rec["issue_type"], rec["verdict"]
    if rec["confidence"] == "low":
      rec["human_review"] = True
    is_problem = (
        issue in ("routing_loop", "routing_blackhole",
                  "blackhole_or_icmp_blocking", "destination_not_reached",
                  "blackhole_suspected")
        or (issue in LOSS_TYPES and verdict in ("real", "likely_real"))
        or (issue == "latency_only" and verdict in ("real", "likely_real")))
    if issue in LOSS_TYPES and not is_problem:
      lat = rec.get("latency_issue")
      if lat:
        # Loss is cosmetic but a real latency issue remains: the latency
        # finding decides the label, verdict and confidence.
        rec["secondary"].insert(0, (
            f"Loss from hop {rec['start_hop']['hop']} ({fmt(rec['real_loss_pct'])}%)"
            f" is {verdict.replace('_', ' ')}: " + rec["justification"][-1]))
        rec["issue_type"] = issue = "latency_only"
        rec["verdict"] = verdict = lat["verdict"]
        rec["real_loss_pct"] = 0.0
        rec["start_hop"] = lat["start_hop"]
        rec["justification"] = []
        conf = confidence_ceiling(rec["probes_sent"])
        rec["confidence"] = lower(conf) if verdict.startswith("likely") else conf
        rec["human_review"] = rec["confidence"] == "low"
        rec.pop("_start", None)
      rec["label"] = LABELS["latency_only"] if lat else LABELS["none"]
    elif is_problem:
      rec["label"] = LABELS[issue]
    else:
      rec["label"] = LABELS["none"]
    if rec["label"] == LABELS["none"] and not T["review_no_issues"]:
      rec["human_review"] = False

    # Combined findings: every real problem on the trace in one line
    lat = rec.get("latency_issue")
    if issue not in LOSS_TYPES:
      rec["loss_cause"] = None
    findings = []
    if issue in LOSS_TYPES:
      cause = rec.get("loss_cause") or {}
      findings.append(
          f"{rec['label']} from hop {rec['start_hop']['hop']}"
          f" (~{fmt(rec['real_loss_pct'])}% real loss"
          + (f", cause: {cause['kind'].replace('_', ' ')}" if cause else "") + ")")
    elif rec["label"] == LABELS["latency_only"]:
      findings.append("No real packet loss")
    elif rec["label"] != LABELS["none"]:
      findings.append(rec["label"])
    if lat:
      findings.append(
          f"Latency Issue ({lat['type'].replace('_', ' ')}, {lat['verdict'].replace('_', ' ')})"
          f" from hop {lat['start_hop']['hop']}")
    rec["findings"] = " + ".join(findings) or LABELS["none"]

    # Confidence score (0-100) within the band of the confidence level
    lat = rec.get("latency_issue")
    if issue == "latency_only" and lat and lat.get("_clarity"):
      clarity, why = lat["_clarity"]
    else:
      clarity, why = rec.get("_clarity") or (0.5, "")
    loss_basis = rec.get("real_loss_pct") or 0.0
    prec = measurement_precision(loss_basis, rec["probes_sent"])
    rec["confidence_score"] = confidence_score(
        rec["confidence"], loss_basis, rec["probes_sent"], clarity)
    half = wilson_width(loss_basis, rec["probes_sent"]) * 50
    rec["confidence_basis"] = (
        f"{rec['probes_sent']} probes pin loss to about +/-{fmt(round(half))} points"
        f" (precision {prec:.2f}); evidence clarity {clip01(clarity):.2f}"
        + (f": {why}" if why else ""))

    # TCP trace for verdicts that rest on ICMP behaviour alone
    if verdict.startswith("likely") or issue in (
        "blackhole_or_icmp_blocking", "destination_not_reached",
        "blackhole_suspected"):
      tgt = rec.get("destination") or "<target>"
      rec["verify_command"] = (
          f"mtr -r -z --tcp -P {T['tcp_port']} -c {T['tcp_probes']} {tgt}")
      what = "delay" if issue == "latency_only" else (
          "silence" if "blackhole" in issue else "loss")
      rec["verify_note"] = (
          f"To confirm, run from {rec.get('source') or 'the same source'}:"
          f" {rec['verify_command']} (use the service's real port). If the {what}"
          f" disappears in the TCP trace it was ICMP-only (cosmetic); if it stays,"
          " it is real")
    else:
      rec["verify_command"] = None
      rec["verify_note"] = None

    # Attribution only for real problems (No Issues needs no escalation)
    resp_hop = None
    if rec["label"] != LABELS["none"]:
      if issue == "routing_loop":
        infos = [self._attribute(hops, h) for h in rec["_loop_hops"]]
        rec["loop_asns"] = sorted({i.get("asn") for i in infos if i.get("asn")})
        rec["responsible"] = infos[0]
        rec["loop_networks"] = infos
      elif rec.get("_start") is not None and issue != "latency_only" and \
          rec["label"] != LABELS["latency_only"]:
        resp_hop = rec["_start"]
      elif rec.get("latency_issue"):
        resp_hop = rec["latency_issue"]["_hop"]
      if resp_hop is not None and hops:
        rec["responsible"] = rec.get("_responsible") or self._attribute(hops, resp_hop)
        prev = [h for h in hops if h["hop"] < resp_hop["hop"] and h["replies"] > 0]
        p_info = None
        if prev and issue not in ("routing_blackhole", "blackhole_or_icmp_blocking"):
          p_info = self._attribute(hops, prev[-1])
          if p_info.get("asn") and rec["responsible"].get("asn") and \
              p_info["asn"] != rec["responsible"]["asn"]:
            rec["boundary"] = {"from": p_info, "to": rec["responsible"]}
        rec["interconnect"] = rec.get("_interconnect") or self._interconnect(
            resp_hop, rec["responsible"], prev[-1] if p_info else None, p_info)
      lat = rec.get("latency_issue")
      if lat and lat["type"] == "path_length" and hops:
        rec["peering"] = self._peering_note(rec, hops)

    # Ping to confirm the end-to-end symptom (NOCC: ping confirms, MTR
    # localises) when the trace is short or the verdict is inferred
    if rec["label"] != LABELS["none"] and (
        rec["probes_sent"] <= T["low_snt_max"] or verdict.startswith("likely")):
      tgt = rec.get("destination") or "<target>"
      rec["ping_command"] = (f"ping {'-6 ' if ':' in tgt else ''}"
                             f"-c {T['ping_count']} {tgt}")
      what = {"latency_only": "delay", "routing_loop": "unreachability",
              "routing_blackhole": "unreachability",
              "blackhole_suspected": "unreachability",
              "blackhole_or_icmp_blocking": "unreachability"}.get(issue, "loss")
      why = ("only " + str(rec["probes_sent"]) + " probes"
             if rec["probes_sent"] <= T["low_snt_max"] else "a likely verdict")
      rec["ping_note"] = (
          f"Confirm the end-to-end {what} with ping before escalating ({why}):"
          f" run from {rec.get('source') or 'the same source'}:"
          f" {rec['ping_command']}. If ping to the destination shows no {what},"
          " the finding is not affecting end-to-end traffic")
    else:
      rec["ping_command"] = rec["ping_note"] = None

    self._reverse_path_caveat(rec, hops)
    lat = rec.get("latency_issue")
    if lat and lat["type"] in ("path_length", "detour") and hops:
      self._network_route(rec, hops)
    rec["queuing"] = self._queuing_check(rec, hops)
    rec["label_justification"] = self._label_text(rec)
    # Strip internal fields
    for k in ("_start", "_loop_hops", "_clarity", "_handoff", "_refused", "_responsible",
              "_interconnect"):
      rec.pop(k, None)
    if rec.get("latency_issue"):
      rec["latency_issue"].pop("_hop", None)
      rec["latency_issue"].pop("_clarity", None)
    return rec

  def _reverse_path_caveat(self, rec, hops):
    """Last-mile caveat: loss/latency that starts in the last few hops and
    carries to the destination may be on the reverse (return) path."""
    if not hops or rec["label"] == LABELS["none"] or rec.get("unreached"):
      return
    starts = []
    if rec["issue_type"] in LOSS_TYPES and rec["verdict"] in ("real", "likely_real") \
        and rec.get("start_hop"):
      starts.append(("loss", rec["start_hop"]["hop"]))
    lat = rec.get("latency_issue")
    if lat and lat["verdict"] in ("real", "likely_real"):
      starts.append(("latency", lat["start_hop"]["hop"]))
    if not starts:
      return
    dest_hop = max(h["hop"] for h in hops)
    n = T["last_mile_hops"]
    last_mile = [(kind, hop) for kind, hop in starts if hop >= dest_hop - n]
    if not last_mile:
      return
    kinds = " / ".join(dict.fromkeys(k for k, _ in last_mile))
    hop_txt = ", ".join(f"hop {hop}" for _, hop in last_mile)
    text = (f"Last-mile caveat ({kinds} starts at {hop_txt}): When the loss/latency"
            " starts close to the destination, it may be loss/latency in the"
            " reverse path.  If you have access to the destination, it is"
            " recommended to run an MTR from the destination to the source IP"
            " to verify whether the reverse path is experiencing loss or latency.")
    rec["secondary"].append(text)
    rec["reverse_path_caveat"] = text

  def _network_route(self, rec, hops):
    """Route by network with the Best RTT each network adds, and a note for any
    big RTT jump at a hand-off between two networks (e.g. Singtel -> Arelion)."""
    groups = []
    for h in hops:
      if h["replies"] <= 0 or not h.get("asn"):
        continue
      if groups and groups[-1]["asn"] == h["asn"]:
        groups[-1]["hops"].append(h)
      else:
        groups.append({"asn": h["asn"], "hops": [h]})
    if len(groups) < 2:
      return
    prev_exit, parts, jumps = 0.0, [], []
    for gi, g in enumerate(groups):
      timed = [h for h in g["hops"] if has_stats(h)]
      name = (self.lookup.asn_name(g["asn"]) if self.lookup.enabled else None) or ""
      name = re.sub(r"^[A-Z0-9-]+\s+-\s+", "", name).strip()
      label = f"AS{g['asn']}" + (f" {name}" if name else "")
      if timed:
        exit_best = timed[-1]["best"]
        parts.append(f"{label} ({'+' if exit_best >= prev_exit else '-'}"
                     f"{fmt(round(abs(exit_best - prev_exit)))} ms)")
        prev_exit = exit_best
      else:
        parts.append(label)
      if gi:
        a, b = groups[gi - 1]["hops"][-1], g["hops"][0]
        if has_stats(a) and has_stats(b) and \
            b["best"] - a["best"] >= T["handoff_jump_ms"]:
          jumps.append(
              f"Hand-off jump: hop {a['hop']} (AS{a['asn']}) -> hop {b['hop']}"
              f" (AS{b['asn']}): +{fmt(round(b['best'] - a['best']))} ms Best"
              f" ({fmt(a['best'])} -> {fmt(b['best'])}) at the hand-off between"
              " the two networks")
    geo = rec.get("geography")
    if geo is not None:
      geo["text"] += ". Route by network (Best RTT each network adds): " + \
          " → ".join(parts)
    rec["secondary"].extend(jumps)

  def _peering_note(self, rec, hops):
    """A detour that ends on Akamai's network: name the hand-off hops.

    Akamai's own route announcements can decide which path traffic takes to
    an Akamai destination, so the transit network alone may not be able to
    fix it.
    """
    resp = [h for h in hops if h["replies"] > 0]
    if not resp:
      return None
    dest = resp[-1]
    d_info = self._attribute(hops, dest)
    if not self._is_own(d_info):
      return None
    first_own = dest
    for h in reversed(resp[:-1]):
      if not self._is_own(self._attribute(hops, h)):
        break
      first_own = h
    i = resp.index(first_own)
    if i == 0:
      return None
    before = resp[i - 1]
    b_info = self._attribute(hops, before)
    c_before = hostname_city(before.get("hostname"))
    c_own = hostname_city(first_own.get("hostname"))

    def where(h, c, info):
      host = h.get("hostname") or h.get("ip") or "???"
      return (f"hop {h['hop']} ({host}, {self._network_text(info)}"
              + (f", {c[0]}" if c else "") + ")")

    resp_net = self._network_text(rec.get("responsible"))
    text = (f"The destination is on Akamai's network ({self._network_text(d_info)})"
            " and the extra delay comes from the route taken to reach it. Traffic"
            f" enters Akamai's network at {where(first_own, c_own, d_info)} from"
            f" {where(before, c_before, b_info)}. Akamai's own route announcements"
            " can decide this path, so escalating to"
            f" {resp_net or 'the transit network'} alone may not fix it: involve"
            " Akamai's network / peering team to check how the prefix is announced"
            " and where the traffic is handed over")
    if c_before and c_own and c_before[0] != c_own[0]:
      text += (f". The hand-off hops are in different cities ({c_before[0]} ->"
               f" {c_own[0]}), so where the hand-off physically happens is unclear:"
               " confirm with BGP / looking-glass data")
    elif not (c_before and c_own):
      text += (". The hand-off location can't be read from the hostnames: confirm"
               " with BGP / looking-glass data")
    return {"text": text, "handoff_from": before["hop"], "handoff_to": first_own["hop"]}

  def _queuing_check(self, rec, hops):
    """StDev-based queuing reading at the hops the verdict depends on."""
    if rec["issue_type"] == "routing_loop" or not hops or rec.get("_handoff") \
        or rec.get("_refused"):
      # (handoff / refused blackhole: nothing answers past the last hop, so its jitter
      # says nothing about queuing on the path)
      return []
    snt = rec["probes_sent"]
    resp = [h for h in hops if h["replies"] > 0]
    if not resp:
      return []
    key = []
    start = rec.get("_start")
    lat = rec.get("latency_issue")
    anchor = start or (lat or {}).get("_hop")
    if anchor:
      clean = None
      for h in resp:
        if h["hop"] >= anchor["hop"]:
          break
        if (has_stats(h) and not is_real_loss_level(h["loss"], snt)
            and h["stdev"] <= stable_limit(h["avg"])):
          clean = h
      if clean:
        key.append(("last clean hop", clean))
      role = {"routing_blackhole": "last hop that answers",
              "blackhole_suspected": "last hop that answers",
              "blackhole_or_icmp_blocking": "last hop that answers",
              "latency_only": "where latency rises"}.get(
                  rec["issue_type"], "where loss starts")
      key.append((role, anchor))
    dest = resp[-1]
    end = "last row" if rec.get("unreached") else "destination"
    if hops[-1]["replies"] > 0 and all(dest is not h for _, h in key):
      key.append((end, dest))
    elif hops[-1]["replies"] > 0:
      key = [(r + f" = {end}" if h is dest else r, h) for r, h in key]

    lines = []
    for role, h in key:
      name = f"Hop {h['hop']} ({role})"
      if not has_stats(h):
        lines.append(f"{name}: only {h['replies']} replies, too few to read"
                     " queuing" if few_replies(h) else
                     f"{name}: no Best / Wrst / StDev figures in this trace,"
                     " can't read queuing")
        continue
      lim, jit = stable_limit(h["avg"]), T["congestion_jitter_ms"]
      gap = h["avg"] - h["best"]
      if h["stdev"] <= lim and gap <= max(T["steady_avg_best_ms"], 0.05 * h["avg"]):
        reading = "no queuing"
      elif h["stdev"] >= jit:
        reading = "queuing (StDev at or above the 5 ms jitter limit)"
      else:
        reading = "minor jitter, below the 5 ms queuing limit"
      lines.append(
          f"{name}: StDev {fmt(h['stdev'])} ms (steady"
          f" {'< ' + fmt(jit) if lim >= jit - 0.05 else '<= ' + fmt(round(lim, 1))},"
          f" queuing >= {fmt(jit)}), Avg-Best {fmt(round(gap, 1))} ms,"
          f" Wrst-Best {fmt(round(h['wrst'] - h['best'], 1))} ms: {reading}")
    if hops[-1]["replies"] > 0 and has_stats(dest):
      if dest["stdev"] <= stable_limit(dest["avg"]):
        lines.append(f"Result: no queuing reaches the {end}, so packets are"
                     " not being held in a congested queue on the way")
      elif dest["stdev"] >= T["congestion_jitter_ms"]:
        lines.append(f"Result: queuing reaches the {end}, consistent with"
                     " congestion somewhere on the path")
      else:
        lines.append(f"Result: only minor jitter reaches the {end}, not"
                     " enough to show congestion")
    return lines

  def _label_text(self, rec):
    label, issue, verdict = rec["label"], rec["issue_type"], rec["verdict"]
    j = list(rec["justification"])
    lat = rec.get("latency_issue")
    if label == LABELS["none"]:
      if issue in LOSS_TYPES:
        head = (f"No Issues. The {fmt(rec['real_loss_pct'])}% loss starting at"
                f" hop {rec['start_hop']['hop']} is {verdict.replace('_', ' ')}"
                " (not real traffic loss)")
      else:
        head = "No Issues. No real loss or latency issue on the path"
      body = j
      if rec["cosmetic"]:
        body = body + ["Ignored as cosmetic: " + "; ".join(rec["cosmetic"])]
    elif label == LABELS["latency_only"]:
      head = (f"Latency Issue ({lat['type'].replace('_', ' ')}) starting at hop"
              f" {lat['start_hop']['hop']}")
      body = [lat["justification"]] + j
    else:
      head = label
      if rec.get("start_hop"):
        head += f" starting at hop {rec['start_hop']['hop']}"
      if issue in LOSS_TYPES:
        head += f" (~{fmt(rec['real_loss_pct'])}% real loss, verdict {verdict})"
      if lat:
        head += (f" + Latency Issue ({lat['type'].replace('_', ' ')}) from hop"
                 f" {lat['start_hop']['hop']}")
      body = j
      if rec.get("loss_cause"):
        body = body + [f"Loss cause: {rec['loss_cause']['text']}"]
      if lat:
        body = body + [f"Also a latency issue: {lat['justification']}"]
    if rec.get("queuing"):
      body.append("Queuing check (StDev): " + "; ".join(rec["queuing"]))
    r = rec.get("responsible")
    if r and label != LABELS["none"]:
      who = self._network_text(r)
      email = r.get("escalation_email")
      body.append(f"Responsible network: {who}" + (
          f", escalate to {email} ({r.get('email_source')})" if email else ""))
      if r.get("note"):
        body.append(r["note"])
      if rec.get("boundary"):
        b = rec["boundary"]
        body.append(
            f"The start hop is at the boundary between"
            f" {self._network_text(b['from'])} and {self._network_text(b['to'])}:"
            " the fault may be on either side of the interconnect")
      if rec.get("interconnect"):
        body.append(rec["interconnect"]["text"])
      if rec.get("peering"):
        body.append(rec["peering"]["text"])
    if lat and lat["type"] == "path_length" and rec.get("geography"):
      body.append("Geography: " + rec["geography"]["text"])
    body.append(f"Confidence: {rec['confidence']} ({rec.get('confidence_score')}/100;"
                f" {rec.get('confidence_basis')})")
    if rec.get("verify_note"):
      body.append(rec["verify_note"])
    if rec.get("ping_note"):
      body.append(rec["ping_note"])
    if rec["human_review"]:
      body.append("Human review required")
    return head + ". " + ". ".join(s.rstrip(".") for s in body) + "."


# --------------------------------------------------------------------------
# Input loading
# --------------------------------------------------------------------------
def _pick(row, names):
  lower_map = {str(k).strip().lower(): k for k in row.keys()}
  for n in names:
    if n in lower_map:
      v = row[lower_map[n]]
      if v is not None and str(v) != "nan":
        return v
  return None


def _rows_to_traces(rows):
  traces = []
  for idx, row in enumerate(rows):
    text = _pick(row, ["trace", "mtr", "text", "content", "output"])
    if text is None or len(str(text).strip()) <= 5:
      continue
    exp = _pick(row, ["expected_rtt_ms"])
    traces.append({
        "issue_id": _pick(row, ["issue_id", "id", "ticket"]) if
        _pick(row, ["issue_id", "id", "ticket"]) is not None else idx,
        "trace": str(text),
        "destination": _pick(row, ["destination", "target", "dest"]),
        "expected_rtt_ms": float(exp) if exp not in (None, "") else None,
    })
  return traces


def load_traces_from_file(filepath, sheet_name="Packet Loss"):
  ext = os.path.splitext(filepath)[1].lower()
  if ext in (".xlsx", ".xls"):
    import pandas as pd
    try:
      df = pd.read_excel(filepath, sheet_name=sheet_name)
    except ValueError:
      print(f"Sheet '{sheet_name}' not found; using the first sheet.",
            file=sys.stderr)
      df = pd.read_excel(filepath, sheet_name=0)
    return _rows_to_traces(df.to_dict("records"))
  if ext == ".csv":
    with open(filepath, newline="", encoding="utf-8-sig") as f:
      return _rows_to_traces(list(csv.DictReader(f)))
  if ext == ".jsonl":
    rows = []
    with open(filepath, encoding="utf-8") as f:
      for line in f:
        if line.strip():
          try:
            rows.append(json.loads(line))
          except json.JSONDecodeError:
            pass
    return _rows_to_traces(rows)
  if ext == ".json":
    with open(filepath, encoding="utf-8") as f:
      data = json.load(f)
    return _rows_to_traces(data if isinstance(data, list) else [data])
  if ext == ".txt":
    with open(filepath, encoding="utf-8") as f:
      content = f.read()
    for pattern in (r"(?m)^(?=\s*(?:Start|Source)\s*:)", r"(?m)^(?=\s*HOST:)"):
      chunks = [c for c in re.split(pattern, content) if c.strip()]
      if len(chunks) > 1:
        break
    else:
      chunks = [content]
    # A command line before "Start:" (e.g. "# mtr ... <target>") belongs to the
    # trace that follows it
    if len(chunks) > 1 and not (HOP_RE.search(chunks[0]) or
                                re.search(r"(?m)^\s*\d+\.", chunks[0])):
      chunks = [chunks[0] + chunks[1]] + chunks[2:]
    rows = [{"trace": c, "issue_id": i} for i, c in enumerate(chunks)
            if HOP_RE.search(c) or re.search(r"(?m)^\s*\d+\.", c)]
    return _rows_to_traces(rows)
  raise ValueError(f"Unsupported file extension: {ext}")


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def _net(info):
  if not info:
    return ""
  asn = f"AS{info['asn']}" if info.get("asn") else ""
  org = info.get("org") or ""
  return " ".join(x for x in [asn, org if org != asn else ""] if x)


def flatten(issue_id, rec):
  no_issue = rec["label"] == LABELS["none"]
  r = {} if no_issue else (rec.get("responsible") or {})
  b = rec.get("boundary")
  lat = rec.get("latency_issue")
  sh = rec.get("start_hop") or {}
  return {
      "issue_id": issue_id,
      "label": rec["label"],
      "findings": rec.get("findings") or "",
      "loss_cause": ((rec.get("loss_cause") or {}).get("kind") or "").replace("_", " "),
      "loss_cause_detail": (rec.get("loss_cause") or {}).get("text") or "",
      "label_justification": rec["label_justification"],
      "issue_type": rec["issue_type"],
      "verdict": rec["verdict"],
      "confidence": rec["confidence"],
      "confidence_score": rec.get("confidence_score"),
      "confidence_basis": rec.get("confidence_basis") or "",
      "human_review": rec["human_review"],
      "verify_command": rec.get("verify_command") or "",
      "real_loss_pct": 0.0 if no_issue else rec["real_loss_pct"],
      "observed_loss_pct": rec["real_loss_pct"],
      "responsible_hop": None if no_issue else sh.get("hop"),
      "responsible_ip": None if no_issue else (sh.get("ip") or sh.get("hostname")),
      "responsible_asn": r.get("asn"),
      "responsible_org": r.get("org"),
      "escalation_email": r.get("escalation_email"),
      "email_source": r.get("email_source"),
      "abuse_email": r.get("abuse_email"),
      "boundary": (f"{_net(b['from'])} ({b['from'].get('escalation_email') or 'no email'})"
                   f" -> {_net(b['to'])}") if b else "",
      "interconnect": ((rec.get("interconnect") or {}).get("text") or ""
                       if not no_issue else ""),
      "latency_issue": (f"{lat['type']} from hop {lat['start_hop']['hop']}"
                        if lat else ""),
      "latency_detail": lat["justification"] if lat else "",
      "geography": (rec.get("geography") or {}).get("text") or "",
      "expected_rtt_ms": (rec.get("geography") or {}).get("expected_rtt_ms"),
      "peering_note": ((rec.get("peering") or {}).get("text") or ""
                       if not no_issue else ""),
      "ping_command": rec.get("ping_command") or "",
      "cosmetic": " | ".join(rec["cosmetic"]),
      "secondary": " | ".join(rec["secondary"]),
      "secondary_verdict": (f"{rec['secondary_verdict']['label']}"
                            f" ({rec['secondary_verdict']['verdict']}): "
                            f"{rec['secondary_verdict']['text']}"
                            if rec.get("secondary_verdict") else ""),
      "reverse_path_caveat": rec.get("reverse_path_caveat") or "",
      "origin_firewall_caveat": rec.get("origin_firewall_caveat") or "",
      "source": rec["source"],
      "destination": rec["destination"],
      "probes_sent": rec["probes_sent"],
  }


def print_hops(rec):
  """The trace as the script parsed it, with the key hops marked."""
  marks = {}
  sh = (rec.get("start_hop") or {}).get("hop")
  if sh is not None:
    marks[sh] = {
        "latency_only": "<-- latency issue starts",
        "routing_blackhole": "<-- last hop that answers",
        "blackhole_suspected": "<-- last hop that answers (repeats)",
        "destination_not_reached": "<-- last row (not the target)",
        "blackhole_or_icmp_blocking": "<-- last hop that answers",
        "routing_loop": "<-- loop starts",
        "none": "",
    }.get(rec["issue_type"], "<-- loss starts" if rec["label"] != LABELS["none"]
          else "<-- loss starts (cosmetic)")
  lat = rec.get("latency_issue")
  if lat and lat["start_hop"]["hop"] not in marks:
    marks[lat["start_hop"]["hop"]] = "<-- latency issue starts"

  def num(v):
    return "" if v is None else f"{v:g}"

  print(f"{'Hop':>3}  {'ASN':<8} {'Host':<34} {'Loss%':>6} {'Snt':>4} {'Last':>7}"
        f" {'Avg':>7} {'Best':>7} {'Wrst':>7} {'StDev':>6}")
  for h in rec["hops"]:
    host = h["ip"] or h["hostname"] or (
        f"({h['unreachable']})" if h.get("unreachable") else "???")
    if h["ip"] and h["hostname"]:
      host = f"{h['ip']} ({h['hostname']})"
    if len(host) > 34:
      host = host[:33] + "~"
    asn = f"AS{h['asn']}" if h["asn"] else "AS???"
    print(f"{h['hop']:>3}. {asn:<8} {host:<34} {h['loss']:>6.1f} {num(h['snt']):>4}"
          f" {num(h['last']):>7} {num(h['avg']):>7} {num(h['best']):>7}"
          f" {num(h['wrst']):>7} {num(h['stdev']):>6}  {marks.get(h['hop'], '')}".rstrip())


def print_report(rec):
  """Readable verdict for a single trace."""
  line = "=" * 72
  print(line)
  lat = rec.get("latency_issue")
  tag = " (suboptimal routing)" if rec["label"] == "Latency Issue" and \
      lat and lat.get("type") == "path_length" else ""
  geo_ = rec.get("geography") or {}
  unverified = bool(geo_.get("lookup_failed") and geo_.get("expected_rtt_ms") is None
                    and not T["path_length_flag_best_ms"]
                    and rec["label"] in (LABELS["none"],))
  print(f"LABEL:        {rec['label']}{tag}"
        + (" (latency unverified)" if unverified else ""))
  if unverified:
    print("Warning:      Latency NOT verified: the destination's location lookup failed"
          " (timeout / network), so the path-length check could not run. Re-run, or"
          " pass --path-rtt-limit <ms>")
  if rec.get("findings") and rec["findings"] != rec["label"]:
    print(f"Findings:     {rec['findings']}")
  print(f"Verdict:      {rec['verdict']}")
  if rec.get("reverse_path_caveat"):
    print(f"  Caveat:     {rec['reverse_path_caveat']}")
  if rec.get("origin_firewall_caveat"):
    print(f"  Caveat:     {rec['origin_firewall_caveat']}")
  print(f"Confidence:   {rec['confidence']} ({rec.get('confidence_score', 'n/a')}/100)")
  if rec.get("confidence_basis"):
    print(f"  Based on:   {rec['confidence_basis']}")
  sv = rec.get("secondary_verdict")
  if sv:
    print(f"Also found:   {sv['label']} (secondary verdict: {sv['verdict']},"
          f" confidence {sv['confidence']})")
    print(f"  Detail:     {sv['text']}")
  print(f"Human review: {'yes' if rec['human_review'] else 'no'}")
  print(f"Trace:        {rec.get('source') or '?'} -> {rec.get('destination') or '?'},"
        f" {rec['probes_sent']} probes")
  if rec.get("geography"):
    print(f"Geography:    {rec['geography']['text']}")
  r = rec.get("responsible")
  if r and rec["label"] != LABELS["none"]:
    sh = rec.get("start_hop") or {}
    if r.get("presumed_hop"):
      print(f"Responsible:  hop {r['presumed_hop']} (silent, presumed"
            f" {r.get('provider') or 'transit provider'} router; last answering hop"
            f" {r['last_answering_hop']}), {_net(r) or 'unknown network'}")
    else:
      print(f"Responsible:  hop {sh.get('hop')} ({sh.get('ip') or sh.get('hostname') or '???'}),"
            f" {_net(r) or 'unknown network'}")
    cond = (" (only if the recommended re-runs still fail at or after this hop)"
            if rec.get("unreached") else "")
    print(f"Escalate to:  {r.get('escalation_email') or 'not found'}"
          f" ({r.get('email_source')}){cond}")
    if (r.get("presumed_hop") or "does not resolve" in (r.get("note") or "")) \
            and r.get("note"):
      print(f"Note:         {r['note']}")
    if rec.get("interconnect"):
      print(f"Interconnect: {'If the re-runs warrant escalation: ' if cond and rec['interconnect'].get('kind') != 'akamai_cluster_in_host_isp' else ''}"
            f"{rec['interconnect']['text']}")
    if rec.get("peering"):
      print(f"Peering:      {rec['peering']['text']}")
  if rec.get("loss_cause"):
    print(f"Loss cause:   {rec['loss_cause']['text']}")
  if rec.get("latency_issue") and rec["label"] != LABELS["latency_only"]:
    print(f"Latency:      {rec['latency_issue']['justification']}")
  if rec.get("hops"):
    print(line)
    print_hops(rec)
    print(line)
  print("Why:")
  for j in rec["justification"]:
    print(f"  - {j}")
  if rec.get("latency_issue"):
    print(f"  - Latency: {rec['latency_issue']['justification']}")
  if rec.get("queuing"):
    print("Queuing check (StDev):")
    for q in rec["queuing"]:
      print(f"  - {q}")
  if rec["cosmetic"]:
    print("Ignored as cosmetic:")
    for c in rec["cosmetic"]:
      print(f"  - {c}")
  if rec["secondary"]:
    print("Notes:")
    for c in rec["secondary"]:
      print(f"  - {c}")
  if rec.get("verify_command"):
    print("Verify with a TCP trace (use the service's real port):")
    print(f"  {rec['verify_command']}")
  if rec.get("ping_command"):
    print("Confirm end-to-end with ping before escalating:")
    print(f"  {rec['ping_command']}")
  for o in rec.get("other_traces", []):
    print(f"Also in this input: {o}")
  print(line)


def main():
  ap = argparse.ArgumentParser(description="Analyze MTR traces (NOC reference rules).")
  ap.add_argument("--input", default="-",
                  help="Excel, CSV, JSON, JSONL or TXT file with traces. Leave"
                       " out (or use '-') to paste a single trace instead")
  ap.add_argument("--target", help="Destination IP, if the trace doesn't show it")
  ap.add_argument("--sheet", default="Packet Loss", help="Excel sheet name")
  ap.add_argument("--output", default=None,
                  help="CSV report (default mtr_analysis_report.csv for files;"
                       " none for a pasted trace)")
  ap.add_argument("--json", dest="json_out", help="Also write full records as JSON")
  ap.add_argument("--full", action="store_true",
                  help="Print the full report for every trace, not one line each")
  ap.add_argument("--no-lookup", action="store_true",
                  help="Skip ASN / organisation / email lookups (offline)")
  ap.add_argument("--path-rtt-limit", type=float, default=None,
                  help="Flag path-length latency when Best exceeds this many ms"
                       " (overrides the expected RTT derived from hostname"
                       " cities; an expected_rtt_ms input column overrides both)")
  ap.add_argument("--timeout", type=float, default=10, help="Lookup timeout (s)")
  ap.add_argument("--own-asns", type=int, nargs="+", default=[], metavar="ASN",
                  help="Extra ASNs to treat as Akamai's own network (interconnect"
                       " check), on top of the built-in list")
  args = ap.parse_args()
  OWN_ASNS.update(args.own_asns)

  if args.path_rtt_limit:
    T["path_length_flag_best_ms"] = args.path_rtt_limit
  lookup = NetworkLookup(enabled=not args.no_lookup, timeout=args.timeout,
                         peeringdb_key=os.environ.get("PEERINGDB_API_KEY"))
  analyzer = MTRAnalyzer(lookup)

  pasted = args.input == "-"
  if pasted:
    if sys.stdin.isatty():
      print("Paste the MTR trace, then press Ctrl-D (Ctrl-Z then Enter on"
            " Windows):", file=sys.stderr)
    text = sys.stdin.read()
    traces = [{"issue_id": "trace", "trace": text, "destination": args.target,
               "expected_rtt_ms": None}]
  else:
    traces = load_traces_from_file(args.input, sheet_name=args.sheet)
    print(f"Loaded {len(traces)} trace(s) from '{args.input}'.")
    if args.target:
      for t in traces:
        t["destination"] = t.get("destination") or args.target
  output = args.output or (None if pasted else "mtr_analysis_report.csv")
  rows, records = [], []
  for item in traces:
    rec = analyzer.analyze(item["trace"], destination=item.get("destination"),
                           expected_rtt_ms=item.get("expected_rtt_ms"))
    rec["issue_id"] = item["issue_id"]
    records.append(rec)
    row = flatten(item["issue_id"], rec)
    row["traces_in_row"] = rec.get("traces_in_row", 1)
    row["other_traces"] = " | ".join(rec.get("other_traces", []))
    rows.append(row)
    if pasted or len(traces) == 1 or args.full:
      if len(traces) > 1:
        print(f"\n### Trace {item['issue_id']}")
      print_report(rec)
    else:
      shown = rec.get("findings") or rec["label"]
      print(f"  [{item['issue_id']}] {shown} ({rec['verdict']},"
            f" {rec['confidence']}{', REVIEW' if rec['human_review'] else ''})")

  if rows and output:
    with open(output, "w", newline="", encoding="utf-8") as f:
      fields = list(dict.fromkeys(k for r in rows for k in r))
      w = csv.DictWriter(f, fieldnames=fields)
      w.writeheader()
      w.writerows(rows)
  if args.json_out:
    with open(args.json_out, "w", encoding="utf-8") as f:
      json.dump(records, f, indent=2, default=str)
  if lookup.errors:
    print(f"Note: {len(lookup.errors)} lookup request(s) failed; affected"
          " fields are blank. First error: " + lookup.errors[0], file=sys.stderr)
  if output:
    print(f"Saved report to '{output}'.")


if __name__ == "__main__":
  main()
