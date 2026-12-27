module github.com/jonwiggins/motepost/hosted

go 1.27.5

replace github.com/jonwiggins/motepost => ..

require (
	github.com/jackc/pgx/v5 v5.13.0
	github.com/jonwiggins/motepost v0.3.0-alpha.1
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	go.etcd.io/bbolt v1.5.1 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)
