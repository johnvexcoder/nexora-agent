package stream

import "time"

// SetUpgradeEvery shortens the mTLS upgrade check; call it before Run.
func (c *Client) SetUpgradeEvery(d time.Duration) { c.upgradeEvery = d }
