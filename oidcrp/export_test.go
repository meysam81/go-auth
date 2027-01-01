package oidcrp

// Held returns how many documents the client keeps and what they weigh.
func (c *Client) Held() (count, weight int) {
	c.documents.mu.Lock()
	defer c.documents.mu.Unlock()
	return c.documents.order.Len(), c.documents.weight()
}

// What one provider and all of them may keep.
const (
	MaxShare = maxShare
	MaxHeld  = maxHeld
)

// MaxOwnFloors is how many key sets one provider may have read again in a minute.
const MaxOwnFloors = maxOwnFloors
