package main

import (
	"fmt"
	"log"
	"strings"
	"time"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// printPacket logs a human-readable summary of p received from remote.
func printPacket(remote string, p wialonips.Packet) {
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] packet %T", remote, p)
	switch p := p.(type) {
	case *wialonips.Login:
		fmt.Fprintf(&b, " id=%s version=%s password=%q", p.ID, p.Version, p.Password)
	case *wialonips.ShortData:
		b.WriteString(describeNav(p.Navigation))
	case *wialonips.Data:
		describeData(&b, p)
	case *wialonips.BlackBox:
		fmt.Fprintf(&b, " records=%d", len(p.Records))
		for i, r := range p.Records {
			switch r := r.(type) {
			case *wialonips.ShortData:
				fmt.Fprintf(&b, "\n  [%d] SD%s", i, describeNav(r.Navigation))
			case *wialonips.Data:
				fmt.Fprintf(&b, "\n  [%d] D", i)
				describeData(&b, r)
			}
		}
	case *wialonips.DriverMessage:
		fmt.Fprintf(&b, " text=%q", p.Text)
	case *wialonips.Snapshot:
		fmt.Fprintf(&b, " name=%s block=%d/%d bytes=%d", p.Name, p.Index, p.Count, len(p.Data))
	default:
		fmt.Fprintf(&b, " %+v", p)
	}
	log.Print(b.String())
}

// describeNav renders the navigation fields that are present.
func describeNav(n wialonips.Navigation) string {
	var b strings.Builder
	if n.Time.IsZero() {
		b.WriteString(" time=NA")
	} else {
		b.WriteString(" time=" + n.Time.Format(time.RFC3339Nano))
	}
	if n.Lat.Valid && n.Lon.Valid {
		fmt.Fprintf(&b, " lat=%.6f lon=%.6f", n.Lat.Value, n.Lon.Value)
	}
	for _, f := range []struct {
		name string
		v    wialonips.Opt[int]
	}{{"speed", n.Speed}, {"course", n.Course}, {"sats", n.Sats}} {
		if f.v.Valid {
			fmt.Fprintf(&b, " %s=%d", f.name, f.v.Value)
		}
	}
	if n.Alt.Valid {
		fmt.Fprintf(&b, " alt=%v", n.Alt.Value)
	}
	return b.String()
}

// describeData appends the D-only fields to b.
func describeData(b *strings.Builder, d *wialonips.Data) {
	b.WriteString(describeNav(d.Navigation))
	if d.HDOP.Valid {
		fmt.Fprintf(b, " hdop=%v", d.HDOP.Value)
	}
	if d.Inputs.Valid || d.Outputs.Valid {
		fmt.Fprintf(b, " inputs=%d outputs=%d", d.Inputs.Value, d.Outputs.Value)
	}
	if len(d.ADC) > 0 {
		fmt.Fprintf(b, " adc=%v", d.ADC)
	}
	if d.IButton != "" {
		fmt.Fprintf(b, " ibutton=%s", d.IButton)
	}
	for _, p := range d.Params {
		fmt.Fprintf(b, "\n  param %s (%d) = %v", p.Name, p.Type, p.Value())
		if c := p.Problem(); c != "" {
			fmt.Fprintf(b, "  [server would answer AD %s]", c)
		}
	}
}
