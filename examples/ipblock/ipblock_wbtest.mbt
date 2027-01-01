///|
fn result_for(
  block : IpBlock,
  direction : Direction,
  seen : Observations,
) -> String {
  describe(evaluate(block, direction, seen), "peer")
}

///|
// Each point must work at both observation points with the other one absent.
fn check_point(block : IpBlock, ip : String, expected : String) -> Unit raise {
  let incoming : Observations = {
    ingress_source: Some(ip),
    egress_destination: None,
  }
  let outgoing : Observations = {
    ingress_source: None,
    egress_destination: Some(ip),
  }
  assert_eq(result_for(block, Ingress, incoming), expected)
  assert_eq(result_for(block, Egress, outgoing), expected)
}

///|
test "two eight-point blocks minus 01x and 110, including the first outside point" {
  let v4 : IpBlock = {
    cidr: "192.0.2.0/29",
    except: ["192.0.2.2/31", "192.0.2.6/32"],
  }
  let v6 : IpBlock = {
    cidr: "2001:db8::/125",
    except: ["2001:db8::2/127", "2001:db8::6/128"],
  }
  let expected : Array[String] = [
    "MATCH", "MATCH", "MISS except[0]", "MISS except[0]", "MATCH", "MATCH", "MISS except[1]",
    "MATCH", "MISS outside",
  ]
  for n, result in expected {
    check_point(v4, "192.0.2.\{n}", result)
    check_point(v6, "2001:db8::\{n}", result)
  }
  check_point(v4, "192.0.1.255", "MISS outside")
  check_point(v6, "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "MISS outside")
}

///|
test "both /0 ranges include their endpoints until explicitly excluded" {
  let last = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
  for
    (cidr, first, middle, end, bits) in [
      ("0.0.0.0/0", "0.0.0.0", "128.0.0.0", "255.255.255.255", 32),
      ("::/0", "::", "8000::", last, 128),
    ] {
    let all : IpBlock = { cidr, except: [], }
    check_point(all, first, "MATCH")
    check_point(all, end, "MATCH")
    let inner : IpBlock = {
      cidr,
      except: ["\{first}/\{bits}", "\{end}/\{bits}"],
    }
    check_point(inner, first, "MISS except[0]")
    check_point(inner, end, "MISS except[1]")
    check_point(inner, middle, "MATCH")
  }
}

///|
test "singleton blocks, equivalent IPv6 spellings and the 64-bit boundary" {
  let v4 : IpBlock = { cidr: "192.0.2.9/32", except: [], }
  check_point(v4, "192.0.2.9", "MATCH")
  check_point(v4, "192.0.2.8", "MISS outside")
  let v6 : IpBlock = { cidr: "2001:db8::f/128", except: [], }
  check_point(v6, "2001:0DB8:0:0:0:0:0:000F", "MATCH")
  check_point(v6, "2001:db8::10", "MISS outside")
  let halves : IpBlock = {
    cidr: "2001:db8::/63",
    except: ["2001:db8:0:1::/64"],
  }
  check_point(halves, "2001:db8::ffff:ffff:ffff:ffff", "MATCH")
  check_point(halves, "2001:db8:0:1::", "MISS except[0]")
  check_point(halves, "2001:db8:0:1:ffff:ffff:ffff:ffff", "MISS except[0]")
  check_point(halves, "2001:db8:0:2::", "MISS outside")
}

///|
test "a valid peer of another family misses, including mapped IPv6" {
  let v4 : IpBlock = { cidr: "0.0.0.0/0", except: [], }
  check_point(v4, "::", "MISS family")
  check_point(v4, "::ffff:192.0.2.1", "MISS family")
  check_point({ cidr: "::/0", except: [], }, "0.0.0.0", "MISS family")
  check_point(
    { cidr: "::ffff:c000:201/128", except: [], },
    "::ffff:192.0.2.1",
    "MATCH",
  )
  let mapped : IpBlock = {
    cidr: "::ffff:192.0.2.0/120",
    except: ["::ffff:192.0.2.255/128"],
  }
  check_point(mapped, "::ffff:c000:200", "MATCH")
  check_point(mapped, "::FFFF:c000:2ff", "MISS except[0]")
  check_point(mapped, "192.0.2.1", "MISS family")
}

///|
test "ingress reads only the observed source, egress only the observed destination" {
  let block : IpBlock = { cidr: "192.0.2.0/29", except: ["192.0.2.2/31"], }
  for
    (src, dst, from, to) in [
      (Some("192.0.2.1"), Some("192.0.2.2"), "MATCH", "MISS except[0]"),
      (Some("192.0.2.2"), Some("192.0.2.1"), "MISS except[0]", "MATCH"),
      (Some("192.0.2.1"), None, "MATCH", "INCOMPLETE peer"),
      (None, Some("192.0.2.1"), "INCOMPLETE peer", "MATCH"),
      (Some(""), Some("192.0.2.1"), "INVALID peer", "MATCH"),
      (Some("192.0.2.1"), Some("bad"), "MATCH", "INVALID peer"),
    ] {
    let observed : Observations = {
      ingress_source: src,
      egress_destination: dst,
    }
    assert_eq(result_for(block, Ingress, observed), from)
    assert_eq(result_for(block, Egress, observed), to)
  }
}

///|
test "missing stays unknown even for /0, supplied malformed points are invalid" {
  let absent : Observations = {
    ingress_source: None,
    egress_destination: None,
  }
  for cidr in ["0.0.0.0/0", "::/0"] {
    let all : IpBlock = { cidr, except: [], }
    assert_eq(result_for(all, Ingress, absent), "INCOMPLETE peer")
    assert_eq(result_for(all, Egress, absent), "INCOMPLETE peer")
    for
      text in [
        "", " 192.0.2.1", "192.0.2.1 ", "192.0.2.256", "192.00.2.1", "192.0.2.1/32",
        "192.0.2.1:443", "2001:db8::1::2", "fe80::1%eth0", "::1/128", "[::1]:443",
        "::ffff:192.0.2.01", "192.0.2.1::", "::192.0.2.1:1", "pod=api",
      ] {
      check_point(all, text, "INVALID peer")
    }
  }
}

///|
test "network syntax is stricter than an IP literal or a masked host" {
  for
    text in [
      "", "192.0.2.1", "192.0.2.1/24", "192.0.2.0/024", "0.0.0.0/-1", "0.0.0.0/33",
      "0.0.0.0/0 ", "192.00.2.0/24", "::", "2001:db8::7/125", "::/129", "::/00",
      "::/+1", "::1::/64", "::/0/0", "::/", "::/4294967296", "0.0.0.0/4294967296",
    ] {
    check_point({ cidr: text, except: ["bad"], }, "bad", "INVALID cidr")
    check_point(
      { cidr: "::/0", except: [text], },
      "::1",
      "INVALID except[0] invalid-network",
    )
  }
}

///|
test "each exception is a same-family strict subset, including after a match" {
  let absent : Observations = {
    ingress_source: None,
    egress_destination: None,
  }
  for
    (network, child, peer, other, equal, wider, neighbor) in [
      (
        "192.0.2.0/29", "192.0.2.2/31", "192.0.2.2", "::/128", "192.0.2.0/29", "192.0.2.0/28",
        "192.0.2.8/32",
      ),
      (
        "2001:db8::/125", "2001:db8::2/127", "2001:db8::2", "0.0.0.0/32", "2001:0DB8::/125",
        "2001:db8::/124", "2001:db8::8/128",
      ),
    ] {
    for
      (bad, reason) in [
        ("bad", "invalid-network"),
        (other, "wrong-family"),
        (equal, "equal-parent"),
        (wider, "not-contained"),
        (neighbor, "not-contained"),
      ] {
      let block : IpBlock = { cidr: network, except: [child, bad, "bad"], }
      let error : String = "INVALID except[1] \{reason}"
      check_point(block, peer, error)
      check_point(block, "203.0.113.1", error)
      check_point(block, "bad", error)
      assert_eq(result_for(block, Ingress, absent), error)
    }
  }
}

///|
test "duplicate and nested exclusions are a union with first index as evidence" {
  let block : IpBlock = {
    cidr: "192.0.2.0/29",
    except: ["192.0.2.2/32", "192.0.2.2/32", "192.0.2.0/30", "192.0.2.4/30"],
  }
  check_point(block, "192.0.2.2", "MISS except[0]")
  check_point(block, "192.0.2.3", "MISS except[2]")
  check_point(block, "192.0.2.7", "MISS except[3]")
}
