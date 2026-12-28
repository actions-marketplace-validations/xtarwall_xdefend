module github.com/xtarwall/xdefend/front/go

go 1.21

require github.com/xtarwall/xdefend/go v0.1.12

// this checkout's Go port (tests and CI); a module that requires this one gets the tagged release above
replace github.com/xtarwall/xdefend/go => ../../go
