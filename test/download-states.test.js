const { test } = require('node:test');
const assert = require('node:assert/strict');
const { EC_DOWNLOAD_STATE } = require('../ECDefs');

// aMule sends a source's state as the raw EDownloadState value (src/Constants.h),
// so any drift here mislabels every later state.
const AMULE_ORDER = [
  'DS_DOWNLOADING', 'DS_ONQUEUE', 'DS_CONNECTED', 'DS_CONNECTING',
  'DS_WAITCALLBACK', 'DS_WAITCALLBACKKAD', 'DS_REQHASHSET', 'DS_NONEEDEDPARTS',
  'DS_TOOMANYCONNS', 'DS_TOOMANYCONNSKAD', 'DS_LOWTOLOWIP', 'DS_BANNED',
  'DS_ERROR', 'DS_NONE', 'DS_REMOTEQUEUEFULL'
];

test('EC_DOWNLOAD_STATE follows aMule\'s EDownloadState', () => {
  assert.deepEqual(EC_DOWNLOAD_STATE, Object.fromEntries(AMULE_ORDER.map((name, i) => [name, i])));
});
