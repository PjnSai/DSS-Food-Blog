// Tests for pagination helpers.

import dotenv from 'dotenv';
import { expect } from 'chai';
import { readPage, pageWindow, buildPagination, MAX_PAGE } from '../../utils/pagination.js';

dotenv.config({ path: '.env.test' });

describe('Pagination', function() {
  it('should read valid page numbers and default anything else to 1', function() {
    expect(readPage('3')).to.equal(3);
    for (const bad of [undefined, '', '0', '-2', 'abc', ['2'], '1e9x']) {
      expect(readPage(bad), String(bad)).to.equal(1);
    }
  });

  it('should cap very large page numbers', function() {
    expect(readPage('999999999')).to.equal(MAX_PAGE);
  });

  it('should turn a page into LIMIT and OFFSET values', function() {
    expect(pageWindow(1, 12)).to.deep.equal({ limit: 12, offset: 0 });
    expect(pageWindow(3, 12)).to.deep.equal({ limit: 12, offset: 24 });
  });

  it('should build previous/next links and keep other query values', function() {
    const p = buildPagination({ page: 2, perPage: 10, total: 35, basePath: '/browse', params: { q: 'pie' } });
    expect(p).to.include({ page: 2, totalPages: 4 });
    expect(p.prevHref).to.equal('/browse?q=pie');
    expect(p.nextHref).to.equal('/browse?q=pie&page=3');
  });

  it('should encode search terms inside the links', function() {
    const p = buildPagination({ page: 1, perPage: 10, total: 30, basePath: '/browse', params: { q: '"><script>&x=1' } });
    expect(p.nextHref).to.not.match(/[<>"]/);
    expect(p.nextHref).to.contain('page=2');
  });

  it('should not offer links past the last page', function() {
    const p = buildPagination({ page: 9, perPage: 10, total: 15, basePath: '/browse' });
    expect(p.page).to.equal(2);
    expect(p.nextHref).to.equal(null);
  });
});
