//go:build !unix

package treedigest

// oNoFollow is unavailable here; the Lstat check before opening and the Stat of the open file still refuse non-regular entries.
const oNoFollow = 0
