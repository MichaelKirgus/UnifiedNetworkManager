jest.mock('../db', () => ({ pool: { connect: jest.fn(), query: jest.fn() } }));

import { recordWorkerSkip, resetWorkerSkips, getWorkerSkips } from './stats';

describe('worker skip counters', () => {
  it('counts total and consecutive skips per worker', () => {
    recordWorkerSkip('t1-skip'); recordWorkerSkip('t1-skip');
    expect(getWorkerSkips('t1-skip')).toEqual({ total: 2, consecutive: 2 });
  });
  it('reset clears consecutive but keeps total', () => {
    recordWorkerSkip('t1-reset'); resetWorkerSkips('t1-reset');
    expect(getWorkerSkips('t1-reset')).toEqual({ total: 1, consecutive: 0 });
  });
  it('unknown worker reads as zeros', () => {
    expect(getWorkerSkips('t1-unknown')).toEqual({ total: 0, consecutive: 0 });
  });
});
