package remoteshell

import "time"

// closeGrace is how long Close waits for a shell to exit before killing it.
const closeGrace = 2 * time.Second

func timeAfter() <-chan time.Time { return time.After(closeGrace) }
