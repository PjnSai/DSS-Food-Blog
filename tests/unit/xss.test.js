// Tests for HTML escaping and YouTube link checking.

import dotenv from 'dotenv';
import { expect } from 'chai';
import { escapeHTML } from '../../utils/sanitize.js';
import { validateVideoUrl } from '../../utils/validation.js';

dotenv.config({ path: '.env.test' });

/*****************************
 * XSS PREVENTION TESTS
 *****************************/
describe('XSS Prevention', function() {
  describe('HTML Escaping', function() {
    it('should escape HTML special characters', function() {
      const input = '<script>alert("XSS")</script>';
      const escaped = escapeHTML(input);
      
      expect(escaped).to.equal('&lt;script&gt;alert(&quot;XSS&quot;)&lt;&#x2F;script&gt;');
    });
    
    it('should escape all potentially dangerous characters', function() {
      const input = '&<>"\'/';
      const escaped = escapeHTML(input);
      
      expect(escaped).to.equal('&amp;&lt;&gt;&quot;&#x27;&#x2F;');
    });

    it('should escape & first, so existing entities cannot be smuggled through', function() {
      expect(escapeHTML('&lt;script&gt;')).to.equal('&amp;lt;script&amp;gt;');
    });

    it('should turn missing values into empty text and other values into escaped text', function() {
      expect(escapeHTML(null)).to.equal('');
      expect(escapeHTML(undefined)).to.equal('');
      expect(escapeHTML(42)).to.equal('42');
      expect(escapeHTML({ toString: () => '<b>' })).to.equal('&lt;b&gt;');
    });
  });
});

/*****************************
 * VIDEO URL TESTS
 *****************************/
describe('Video URL validation', function() {
  const embed = 'https://www.youtube.com/embed/dQw4w9WgXcQ';

  it('should turn watch, short and embed links into one canonical embed URL', function() {
    expect(validateVideoUrl('https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=5s')).to.equal(embed);
    expect(validateVideoUrl('https://youtu.be/dQw4w9WgXcQ?si=abc')).to.equal(embed);
    expect(validateVideoUrl('https://www.youtube.com/embed/dQw4w9WgXcQ')).to.equal(embed);
  });

  it('should return an empty string when no video is given', function() {
    expect(validateVideoUrl('')).to.equal('');
  });

  it('should reject other hosts, non-HTTPS links and script URLs', function() {
    expect(() => validateVideoUrl('https://evil.example/watch?v=dQw4w9WgXcQ')).to.throw();
    expect(() => validateVideoUrl('http://www.youtube.com/watch?v=dQw4w9WgXcQ')).to.throw();
    expect(() => validateVideoUrl('javascript:alert(1)')).to.throw();
  });

  it('should reject YouTube pages that are not a video and malformed IDs', function() {
    expect(() => validateVideoUrl('https://www.youtube.com/redirect?q=https://evil.example')).to.throw();
    expect(() => validateVideoUrl('https://www.youtube.com/watch?v="><script>alert(1)</script>')).to.throw();
  });
});
