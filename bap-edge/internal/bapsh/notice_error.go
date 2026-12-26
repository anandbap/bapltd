package bapsh

// noticeError reads as the approval notice alone; errors.Is still finds why the permit refused.
type noticeError struct {
	notice string
	cause  error
}

func (e *noticeError) Error() string { return e.notice }
func (e *noticeError) Unwrap() error { return e.cause }
