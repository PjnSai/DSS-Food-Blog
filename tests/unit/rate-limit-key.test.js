import { expect } from "chai";
import { clientKey, createRateLimiter } from "../../middleware/rateLimit.js";

describe("Rate limit client key", () => {
  it("leaves IPv4 addresses alone", () => {
    expect(clientKey("203.0.113.9")).to.equal("203.0.113.9");
  });

  it("counts an IPv4-mapped IPv6 address as the IPv4 address", () => {
    expect(clientKey("::ffff:203.0.113.9")).to.equal("203.0.113.9");
  });

  it("groups every address in one IPv6 /64 under the same key", () => {
    const a = clientKey("2001:db8:1:2::1");
    const b = clientKey("2001:0db8:0001:0002:ffff:ffff:ffff:ffff");
    expect(a).to.equal(b);
    expect(a).to.equal("2001:0db8:0001:0002::/64");
  });

  it("keeps different /64 networks apart", () => {
    expect(clientKey("2001:db8:1:2::1")).to.not.equal(clientKey("2001:db8:1:3::1"));
  });

  it("expands :: correctly when it sits inside the first four groups", () => {
    expect(clientKey("2001:db8::1")).to.equal("2001:0db8:0000:0000::/64");
    expect(clientKey("::1")).to.equal("0000:0000:0000:0000::/64");
  });

  it("answers 429 for the 4th request from different addresses in one /64", () => {
    const limiter = createRateLimiter({ name: "t", windowMs: 60000, max: 3 });
    const send = (ip) => {
      const res = { headers: {}, set(k, v) { this.headers[k] = v; }, status(c) { this.code = c; return this; }, send() { return this; } };
      let passed = false;
      limiter({ ip }, res, () => { passed = true; });
      return { passed, code: res.code };
    };
    expect(send("2001:db8:9:9::1").passed).to.equal(true);
    expect(send("2001:db8:9:9::2").passed).to.equal(true);
    expect(send("2001:db8:9:9::3").passed).to.equal(true);
    const blocked = send("2001:db8:9:9:aaaa::4");
    expect(blocked.passed).to.equal(false);
    expect(blocked.code).to.equal(429);
    expect(send("2001:db8:9:8::1").passed).to.equal(true);
  });
});
