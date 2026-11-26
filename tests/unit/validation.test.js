// Tests for signup, password, recipe and comment input checks.

import dotenv from 'dotenv';
import { expect } from 'chai';
import sinon from 'sinon';
import axios from 'axios';
import { isPwned } from '../../utils/checkPwnedPassword.js';
import { validateSignupInput, isValidPassword, validateComment, cleanRecipeLists } from '../../utils/validation.js';
import { SIZE_LIMITS } from '../../config/securityLimits.js';

dotenv.config({ path: '.env.test' });

/*****************************
 * INPUT VALIDATION TESTS
 *****************************/
describe('Input Validation', function() {
  describe('Sign-up Validation', function() {
    it('should accept valid input data', function() {
      const fname = 'John';
      const lname = 'Doe';
      const email = 'john.doe@example.com';
      const password = 'StrongP@ssw0rd';
      const passwordConf = 'StrongP@ssw0rd';
      const phone = '1234567890';
      
      expect(() => validateSignupInput(fname, lname, email, password, passwordConf, phone)).to.not.throw();
    });
    
    it('should reject empty input fields', function() {
      const fname = '';
      const lname = 'Doe';
      const email = 'john.doe@example.com';
      const password = 'StrongP@ssw0rd';
      const passwordConf = 'StrongP@ssw0rd';
      
      expect(() => validateSignupInput(fname, lname, email, password, passwordConf)).to.throw('Empty input fields!');
    });
    
    it('should reject invalid email format', function() {
      const fname = 'John';
      const lname = 'Doe';
      const email = 'not-an-email';
      const password = 'StrongP@ssw0rd';
      const passwordConf = 'StrongP@ssw0rd';
      
      expect(() => validateSignupInput(fname, lname, email, password, passwordConf)).to.throw('Invalid email address');
    });
    
    it('should reject a password that is too short even with every character type', function() {
      const fname = 'John';
      const lname = 'Doe';
      const email = 'john.doe@example.com';
      const password = 'Short1a';
      const passwordConf = 'Short1a';
      
      expect(() => validateSignupInput(fname, lname, email, password, passwordConf)).to.throw('Password must be at least 8 characters long and include an uppercase letter, lowercase letter, and number.');
    });
    
    it('should reject mismatched passwords', function() {
      const fname = 'John';
      const lname = 'Doe';
      const email = 'john.doe@example.com';
      const password = 'StrongP@ssw0rd';
      const passwordConf = 'DifferentP@ssw0rd';
      
      expect(() => validateSignupInput(fname, lname, email, password, passwordConf)).to.throw('Passwords do not match');
    });
    
    it('should reject invalid name formats', function() {
      const fname = 'John123';
      const lname = 'Doe';
      const email = 'john.doe@example.com';
      const password = 'StrongP@ssw0rd';
      const passwordConf = 'StrongP@ssw0rd';
      
      expect(() => validateSignupInput(fname, lname, email, password, passwordConf)).to.throw('Invalid name');
    });
    
    it('should reject invalid phone numbers', function() {
      const fname = 'John';
      const lname = 'Doe';
      const email = 'john.doe@example.com';
      const password = 'StrongP@ssw0rd';
      const passwordConf = 'StrongP@ssw0rd';
      const phone = 'abc123';
      
      expect(() => validateSignupInput(fname, lname, email, password, passwordConf, phone)).to.throw('Invalid phone number');
    });
  });
  
  describe('Password Strength Validation', function() {
    it('should accept exactly 8 characters and reject 7 when every character type is present', function() {
      expect(isValidPassword('Aa1aaaaa')).to.be.true;
      expect(isValidPassword('Aa1aaaa')).to.be.false;
    });

    it('should reject a password missing exactly one character type', function() {
      expect(isValidPassword('password1'), 'no uppercase').to.be.false;
      expect(isValidPassword('PASSWORD1'), 'no lowercase').to.be.false;
      expect(isValidPassword('Passwordx'), 'no digit').to.be.false;
    });

    it('should refuse anything that is not text', function() {
      for (const bad of [undefined, null, 12345678, ['Aa1aaaaa'], { length: 9 }]) {
        expect(isValidPassword(bad), JSON.stringify(bad)).to.be.false;
      }
    });
  });
  
  describe('Pwned Password Check', function() {
    let axiosStub;
    
    beforeEach(function() {
      axiosStub = sinon.stub(axios, 'get');
    });
    
    afterEach(function() {
      axiosStub.restore();
    });
    
    it('should detect commonly used compromised passwords', async function() {
      // Mock k-Anonymity API response for "password"
      // SHA-1 of "password" = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
      // Prefix = 5BAA6, Suffix = 1E4C9B93F3F0682250B6CF8331B7EE68FD8
      
      // The real service answers with CRLF line endings.
      axiosStub.resolves({
        data: '0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\nOTHERHASH:123'
      });

      const result = await isPwned('password');
      expect(result).to.be.true;
    });

    it('should send only the first 5 characters of the SHA-1 hash (k-anonymity)', async function() {
      axiosStub.resolves({ data: '' });
      await isPwned('password');
      const [url] = axiosStub.firstCall.args;
      expect(url).to.equal('https://api.pwnedpasswords.com/range/5BAA6');
      expect(url.split('/range/')[1], 'only the 5-character prefix is sent').to.have.lengthOf(5);
      expect(url).to.not.contain('1E4C9B93F3F0682250B6CF8331B7EE68FD8');
      expect(url).to.not.contain('?');
    });

    it('should not treat a suffix that only starts the same as a match', async function() {
      axiosStub.resolves({ data: '1E4C9B93F3F0682250B6CF8331B7EE68FD9:5\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD:5' });
      expect(await isPwned('password')).to.be.false;
    });
    
    it('should approve unique passwords', async function() {
      axiosStub.resolves({ data: 'SOMEHASH:123\nOTHERHASH:456' });
      
      const result = await isPwned('UniqueAndStrong!P@ssw0rd');
      expect(result).to.be.false;
    });
    
    it('should fail closed when the API is unavailable', async function() {
      axiosStub.rejects(new Error('API Connection Failed'));
      try {
        await isPwned('password');
        throw new Error('Expected password check to fail');
      } catch (err) {
        expect(err.message).to.contain('Password security check is temporarily unavailable');
      }
    });
  });
});

describe('Recipe list cleaning', function() {
  it('should keep only non-empty text ingredients and steps', function() {
    const lists = cleanRecipeLists({ ingredients: ['flour', '', '  ', { a: 1 }, ' eggs '], steps: 'Mix' });
    expect(lists.ingredients).to.deep.equal(['flour', 'eggs']);
    expect(lists.steps).to.deep.equal(['Mix']);
  });

  it('should keep only the tags the form offers, once each', function() {
    expect(cleanRecipeLists({ tags: ['vegan', 'vegan', '<script>', 'dessert'] }).tags)
      .to.deep.equal(['vegan', 'dessert']);
  });
});

describe('Comment validation', function() {
  it('should accept and trim normal comments', function() {
    expect(validateComment('  Lovely recipe!  ')).to.equal('Lovely recipe!');
  });

  it('should keep markup as plain text (it is escaped when shown)', function() {
    expect(validateComment('<script>alert(1)</script>')).to.equal('<script>alert(1)</script>');
  });

  it('should accept a comment of exactly the maximum length and refuse one character more', function() {
    expect(validateComment('x'.repeat(SIZE_LIMITS.commentLength))).to.have.length(SIZE_LIMITS.commentLength);
    expect(() => validateComment('x'.repeat(SIZE_LIMITS.commentLength + 1))).to.throw(/between 1 and/);
  });

  it('should reject empty and non-text comments', function() {
    expect(() => validateComment('   ')).to.throw(/between 1 and/);
    expect(() => validateComment(['hi'])).to.throw('Invalid comment.');
    expect(() => validateComment(undefined)).to.throw('Invalid comment.');
  });
});

describe('Name and email limits', function() {
  const ok = (f, l, e = 'john.doe@example.com') => validateSignupInput(f, l, e, 'StrongP@ssw0rd', 'StrongP@ssw0rd');

  it('should accept names from any language, with hyphens, apostrophes and spaces', function() {
    for (const name of ['José', 'Núñez', "O'Brien", 'Mary-Ann', 'Anne Marie', 'Zoë', 'Łukasz', '李', 'O’Neil']) {
      expect(() => ok(name, 'Doe'), name).to.not.throw();
    }
  });

  it('should still reject markup, digits, symbols and leading punctuation in names', function() {
    for (const name of ['<b>x</b>', 'John123', '-John', "'", 'a;b', 'a\nb', '" onmouseover=', '../x']) {
      expect(() => ok(name, 'Doe'), JSON.stringify(name)).to.throw('Invalid name');
    }
  });

  it('should refuse names and emails over the length limits', function() {
    expect(() => ok('A'.repeat(SIZE_LIMITS.nameLength + 1), 'Doe')).to.throw('Invalid name');
    expect(() => ok('A'.repeat(SIZE_LIMITS.nameLength), 'Doe')).to.not.throw();
    expect(() => ok('John', 'Doe', 'a'.repeat(SIZE_LIMITS.emailLength) + '@example.com')).to.throw('Invalid email');
  });
});
