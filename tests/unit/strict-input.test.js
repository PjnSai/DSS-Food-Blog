import { expect } from "chai";
import {
  ValidationError, wholeNumber, validateRecipeInput, validateComment, validateVideoUrl,
  validateSignupInput, isValidPassword, PASSWORD_MAX_LENGTH,
} from "../../utils/validation.js";

const goodRecipe = () => ({
  title: "Soup", description: "Warm", prep_time: "10", cook_time: "20", servings: "4",
  ingredients: ["water"], steps: ["boil"],
});

describe("Whole-number parsing", () => {
  it("accepts digits from 1 to 100000", () => {
    expect(wholeNumber("1")).to.equal(1);
    expect(wholeNumber(" 100000 ")).to.equal(100000);
  });

  it("rejects exponent, hex, sign, decimal, trailing text, zero, too large, empty and non-text", () => {
    for (const bad of ["1e3", "0x10", "-5", "+5", "1.5", "12abc", "0", "100001", "1000000", "", "  ", undefined, null, 5, ["5"]]) {
      expect(wholeNumber(bad), String(bad)).to.equal(null);
    }
  });
});

describe("User-facing validation errors", () => {
  it("marks recipe, comment and video errors as safe to show", () => {
    const attempts = [
      () => validateRecipeInput({ ...goodRecipe(), prep_time: "1e3" }),
      () => validateRecipeInput({ ...goodRecipe(), title: "" }),
      () => validateComment(""),
      () => validateVideoUrl("https://evil.example/x"),
    ];
    for (const fn of attempts) {
      try { fn(); expect.fail("should have thrown"); } catch (e) {
        expect(e).to.be.instanceOf(ValidationError);
        expect(e.userFacing).to.equal(true);
      }
    }
  });

  it("names the number rule in the message", () => {
    expect(() => validateRecipeInput({ ...goodRecipe(), servings: "0" })).to.throw(/whole number from 1 to 100000/);
  });
});

describe("NUL characters (PostgreSQL cannot store them)", () => {
  it("are rejected in the title, description, ingredients, steps and comments", () => {
    expect(() => validateRecipeInput({ ...goodRecipe(), title: "a\u0000b" })).to.throw(/invalid characters/);
    expect(() => validateRecipeInput({ ...goodRecipe(), description: "a\u0000b" })).to.throw(/invalid characters/);
    expect(() => validateRecipeInput({ ...goodRecipe(), ingredients: ["a\u0000"] })).to.throw(/invalid characters/);
    expect(() => validateRecipeInput({ ...goodRecipe(), steps: ["\u0000"] })).to.throw(/invalid characters/);
    expect(() => validateComment("hi\u0000")).to.throw(ValidationError);
  });
});

describe("Password length cap", () => {
  const pw = (n) => "Aa1" + "x".repeat(n - 3);

  it("allows at least 64 characters (NIST SP 800-63B) and up to the cap", () => {
    expect(PASSWORD_MAX_LENGTH).to.be.at.least(64);
    expect(isValidPassword(pw(64))).to.equal(true);
    expect(isValidPassword(pw(PASSWORD_MAX_LENGTH))).to.equal(true);
  });

  it("rejects one character over the cap, with a clear message at signup", () => {
    expect(isValidPassword(pw(PASSWORD_MAX_LENGTH + 1))).to.equal(false);
    const long = pw(PASSWORD_MAX_LENGTH + 1);
    expect(() => validateSignupInput("Ann", "Lee", "a@b.co", long, long, null))
      .to.throw(`Password must be no longer than ${PASSWORD_MAX_LENGTH} characters.`);
  });
});
