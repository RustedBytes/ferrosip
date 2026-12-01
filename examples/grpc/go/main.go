// ferrosipctl: a small client for ferrosip's gRPC API, and an example
// Router service for `await grpc.decide(…)`.
//
//	export FERROSIP_GRPC=127.0.0.1:50051 FERROSIP_TOKEN=...
//	ferrosipctl call ul.dump
//	ferrosipctl regs [aor]
//	ferrosipctl stats tm: [-watch 5000]
//	ferrosipctl events registration dialog bridge
//	ferrosipctl events -resume 1796136775332:1042 registration
//	ferrosipctl bridge sip:agent7@pbx.example.com sip:+15551234567@pbx.example.com
//	ferrosipctl move 1 b sip:supervisor@pbx.example.com
//	ferrosipctl end 1
//	ferrosipctl tables
//	ferrosipctl get routes 15551234567
//	ferrosipctl push -replace routes routes.csv
//	ferrosipctl router -listen 127.0.0.1:50052 -carrier carrier-a=sip:10.0.0.5:5060 -carrier carrier-b=sip:10.0.0.6:5060
//
// Run ./gen.sh first (it writes gen/ferrosipv1).
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "example.com/ferrosip-grpc/gen/ferrosipv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage: ferrosipctl <command> [args]
  call <method> [params_json]   run a management command
  methods                       every command
  regs [aor]                    registrations
  stats [spec] [-watch MS]      statistics (spec: tm:, tm:rpl_received, empty: all)
  events [-resume EPOCH:SEQ] [topic...]   follow events (registration dialog destination security sip bridge)
  calls                         calls in progress (dialog module)
  bridge <a> <b> [proxy]        call a, then b, and join them (b2bua module)
  move <id> <a|b> <target>      replace a party of a bridge
  end <id>                      end a bridge
  tables                        the shared tables
  get <table> [key...]          entries of a table (every one, or these keys)
  push [-replace] [-ints] [-batch N] <table> <file.csv>   load a table: key,value[,ttl_secs] (empty value: delete)
  router [-listen ADDR] [-carrier NAME=URI]...   serve the example Router`)
	os.Exit(2)
}

// ctx carries the bearer token (FERROSIP_TOKEN) and stops on Ctrl-C.
func ctx() (context.Context, context.CancelFunc) {
	c, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	if t := os.Getenv("FERROSIP_TOKEN"); t != "" {
		c = metadata.AppendToOutgoingContext(c, "authorization", "Bearer "+t)
	}
	return c, cancel
}

func dial() *grpc.ClientConn {
	addr := os.Getenv("FERROSIP_GRPC")
	if addr == "" {
		addr = "127.0.0.1:50051"
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fail(err)
	}
	return conn
}

func fail(err error) {
	if s, ok := status.FromError(err); ok {
		fmt.Fprintf(os.Stderr, "%s: %s\n", strings.ToUpper(codeName(s.Code().String())), s.Message())
	} else {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(1)
}

// codeName turns "NotFound" into "Not_Found" → "NOT_FOUND", as gRPC writes codes.
func codeName(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && r >= 'A' && r <= 'Z' {
			b.WriteByte('_')
		}
		b.WriteRune(r)
	}
	return b.String()
}

var topics = map[string]pb.Topic{
	"registration": pb.Topic_TOPIC_REGISTRATION,
	"dialog":       pb.Topic_TOPIC_DIALOG,
	"destination":  pb.Topic_TOPIC_DESTINATION,
	"security":     pb.Topic_TOPIC_SECURITY,
	"sip":          pb.Topic_TOPIC_SIP,
	"bridge":       pb.Topic_TOPIC_BRIDGE,
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "router" {
		router(args)
		return
	}
	conn := dial()
	defer conn.Close()
	c, cancel := ctx()
	defer cancel()
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	var err error
	switch cmd {
	case "call":
		var r *pb.CallResponse
		r, err = pb.NewControlClient(conn).Call(c, &pb.CallRequest{Method: arg(0), ParamsJson: arg(1)})
		if err == nil {
			var v any
			_ = json.Unmarshal([]byte(r.ResultJson), &v)
			out, _ := json.MarshalIndent(v, "", "  ")
			fmt.Println(string(out))
		}
	case "methods":
		var r *pb.ListMethodsResponse
		r, err = pb.NewControlClient(conn).ListMethods(c, &pb.ListMethodsRequest{})
		if err == nil {
			for _, m := range r.Methods {
				fmt.Printf("%-32s %s\n", m.Name, m.Help)
			}
		}
	case "regs":
		var r *pb.ListRegistrationsResponse
		r, err = pb.NewRegistrationsClient(conn).List(c, &pb.ListRegistrationsRequest{Aor: arg(0)})
		if err == nil {
			for _, a := range r.Aors {
				fmt.Println(a.Aor)
				for _, ct := range a.Contacts {
					q := ""
					if ct.Q != nil {
						q = fmt.Sprintf(" q=%g", *ct.Q)
					}
					fmt.Printf("  %s  %ds%s  from %s  %s\n", ct.Uri, ct.ExpiresSecs, q, ct.Received, ct.UserAgent)
				}
			}
		}
	case "stats":
		fs := flag.NewFlagSet("stats", flag.ExitOnError)
		watch := fs.Uint("watch", 0, "a snapshot every MS milliseconds")
		spec := ""
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			spec, args = args[0], args[1:]
		}
		_ = fs.Parse(args)
		err = stats(c, pb.NewStatsClient(conn), spec, uint32(*watch))
	case "events":
		fs := flag.NewFlagSet("events", flag.ExitOnError)
		resume := fs.String("resume", "", "first the events after this one (EPOCH:SEQ, as printed)")
		_ = fs.Parse(args)
		err = events(c, pb.NewEventsClient(conn), fs.Args(), *resume)
	case "calls":
		var r *pb.ListCallsResponse
		r, err = pb.NewCallsClient(conn).List(c, &pb.ListCallsRequest{})
		if err == nil {
			for _, k := range r.Calls {
				fmt.Printf("%s  %-9s  %s -> %s  %ds\n", k.CallId, k.State, k.FromUri, k.ToUri, k.DurationSecs)
			}
		}
	case "bridge":
		var r *pb.CreateBridgeResponse
		r, err = pb.NewBridgesClient(conn).Create(c, &pb.CreateBridgeRequest{A: arg(0), B: arg(1), OutboundProxy: arg(2)})
		if err == nil {
			fmt.Println(r.Id)
		}
	case "move":
		var id uint64
		fmt.Sscan(arg(0), &id)
		party := pb.Party_PARTY_CALLER
		if arg(1) == "b" {
			party = pb.Party_PARTY_CALLEE
		}
		_, err = pb.NewBridgesClient(conn).Move(c, &pb.MoveRequest{Id: id, Party: party, Target: arg(2)})
	case "end":
		var id uint64
		fmt.Sscan(arg(0), &id)
		_, err = pb.NewBridgesClient(conn).End(c, &pb.EndRequest{Id: id})
	case "tables":
		var r *pb.ListTablesResponse
		r, err = pb.NewTablesClient(conn).List(c, &pb.ListTablesRequest{})
		if err == nil {
			for _, t := range r.Tables {
				expire := ""
				if t.AutoexpireSecs > 0 {
					expire = fmt.Sprintf("  autoexpire %ds", t.AutoexpireSecs)
				}
				fmt.Printf("%-24s %d entries%s\n", t.Name, t.Items, expire)
			}
		}
	case "get":
		var keys []string
		if len(args) > 1 {
			keys = args[1:]
		}
		var r *pb.GetEntriesResponse
		r, err = pb.NewTablesClient(conn).Get(c, &pb.GetEntriesRequest{Table: arg(0), Keys: keys})
		if err == nil {
			for _, e := range r.Entries {
				var v any = e.GetStr()
				if _, ok := e.Value.(*pb.Entry_Int); ok {
					v = e.GetInt()
				}
				ttl := ""
				if e.GetTtlSecs() > 0 {
					ttl = fmt.Sprintf("  (%ds left)", e.GetTtlSecs())
				}
				fmt.Printf("%s\t%v%s\n", e.Key, v, ttl)
			}
		}
	case "push":
		fs := flag.NewFlagSet("push", flag.ExitOnError)
		replace := fs.Bool("replace", false, "the table becomes exactly the file")
		ints := fs.Bool("ints", false, "the values are integers (Int, Counter and Bool tables)")
		batch := fs.Int("batch", 5000, "entries per message")
		_ = fs.Parse(args)
		if fs.NArg() != 2 {
			usage()
		}
		err = push(c, pb.NewTablesClient(conn), fs.Arg(0), fs.Arg(1), *replace, *ints, *batch)
	default:
		usage()
	}
	if err != nil && c.Err() == nil {
		fail(err)
	}
}

// push loads a CSV file (key,value[,ttl_secs]; an empty value deletes the
// key) into a table, batch entries per message.
func push(c context.Context, t pb.TablesClient, table, file string, replace, ints bool, batch int) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	rd := csv.NewReader(f)
	rd.FieldsPerRecord = -1
	rd.Comment = '#'
	mode := pb.PushMode_PUSH_MODE_MERGE
	if replace {
		mode = pb.PushMode_PUSH_MODE_REPLACE
	}
	// The whole file is checked before anything is sent: a bad row midway
	// would leave a MERGE half applied.
	var entries []*pb.Entry
	for {
		row, err := rd.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(row) == 0 || row[0] == "" {
			continue
		}
		e := &pb.Entry{Key: row[0]}
		if len(row) > 1 && row[1] != "" {
			if ints {
				n, err := strconv.ParseInt(row[1], 10, 64)
				if err != nil {
					return fmt.Errorf("%s: %w", row[0], err)
				}
				e.Value = &pb.Entry_Int{Int: n}
			} else {
				e.Value = &pb.Entry_Str{Str: row[1]}
			}
		}
		if len(row) > 2 && row[2] != "" {
			n, err := strconv.ParseUint(row[2], 10, 64)
			if err != nil {
				return fmt.Errorf("%s: ttl: %w", row[0], err)
			}
			e.TtlSecs = &n
		}
		entries = append(entries, e)
	}
	stream, err := t.Push(c)
	if err != nil {
		return err
	}
	// At least one message: it names the table and mode (a REPLACE with
	// nothing empties the table).
	for i := 0; i == 0 || i < len(entries); i += batch {
		end := min(i+batch, len(entries))
		if err := stream.Send(&pb.PushEntriesRequest{Table: table, Mode: mode, Entries: entries[i:end]}); err != nil {
			break // CloseAndRecv says why
		}
	}
	r, err := stream.CloseAndRecv()
	if err != nil {
		return err
	}
	fmt.Printf("set %d, deleted %d, removed %d\n", r.Set, r.Deleted, r.Removed)
	return nil
}

func stats(c context.Context, s pb.StatsClient, spec string, watch uint32) error {
	show := func(snap *pb.StatsSnapshot) {
		for _, st := range snap.Stats {
			change := ""
			if st.Delta != 0 {
				change = fmt.Sprintf("  (%+d)", st.Delta)
			}
			fmt.Printf("%s:%s = %d%s\n", st.Group, st.Name, st.Value, change)
		}
	}
	if watch == 0 {
		snap, err := s.Get(c, &pb.GetStatsRequest{Spec: spec})
		if err == nil {
			show(snap)
		}
		return err
	}
	stream, err := s.Watch(c, &pb.WatchStatsRequest{Spec: spec, IntervalMs: watch})
	if err != nil {
		return err
	}
	for {
		snap, err := stream.Recv()
		if err != nil {
			return err
		}
		fmt.Printf("--- %d\n", snap.TimeUnixMs)
		show(snap)
	}
}

func events(c context.Context, e pb.EventsClient, names []string, resume string) error {
	req := &pb.SubscribeRequest{}
	if resume != "" {
		if _, err := fmt.Sscanf(resume, "%d:%d", &req.Epoch, &req.ResumeAfter); err != nil {
			return fmt.Errorf("-resume EPOCH:SEQ: %w", err)
		}
	}
	for _, n := range names {
		t, ok := topics[n]
		if !ok {
			return fmt.Errorf("unknown topic %q", n)
		}
		req.Topics = append(req.Topics, t)
	}
	stream, err := e.Subscribe(c, req)
	if err != nil {
		return err
	}
	for {
		ev, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if ev.Dropped > 0 {
			fmt.Printf("(lost %d events: reading too slowly)\n", ev.Dropped)
		}
		if ev.Gap {
			fmt.Println("(events may be missing before this one: resync with regs / calls)")
		}
		// EPOCH:SEQ is what -resume takes to carry on after this event.
		if ev.Seq > 0 {
			fmt.Printf("[%d:%d] ", ev.Epoch, ev.Seq)
		}
		switch k := ev.Kind.(type) {
		case *pb.Event_Registration:
			r := k.Registration
			fmt.Printf("registration %s %s %s %ds\n", r.Change, r.Aor, r.Contact, r.Expires)
		case *pb.Event_Dialog:
			d := k.Dialog
			fmt.Printf("dialog %s %s %s -> %s %s\n", d.State, d.CallId, d.FromUri, d.ToUri, d.EndReason)
		case *pb.Event_Bridge:
			b := k.Bridge
			fmt.Printf("bridge %d %s a=%s b=%s %s\n", b.Id, b.State, b.A, b.B, b.Cause)
		case *pb.Event_Sip:
			m := k.Sip
			fmt.Printf("--- %s %s -> %s\n%s\n", m.Direction, m.Src, m.Dst, m.Data)
		default:
			fmt.Println(ev.Kind)
		}
	}
}

// Router: carrier selection with failover. The first try goes to the first
// carrier, each "failover …" to the next one (remembered per Call-ID: the
// request it is asked about doesn't carry headers it added earlier), and
// when none is left the call is rejected. Premium numbers are refused.
type Router struct {
	pb.UnimplementedRouterServer
	carriers [][2]string
	mu       sync.Mutex
	tries    map[string]tried
}

type tried struct {
	index int
	at    time.Time
}

func (r *Router) next(callID string, failover bool) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for k, t := range r.tries {
		if now.Sub(t.at) > 5*time.Minute {
			delete(r.tries, k)
		}
	}
	i := 0
	if t, ok := r.tries[callID]; ok && failover {
		i = t.index + 1
	}
	r.tries[callID] = tried{i, now}
	return i
}

func (r *Router) Decide(_ context.Context, req *pb.RouteRequest) (*pb.RouteDecision, error) {
	if strings.Contains(req.RequestUri, "sip:+1900") {
		return &pb.RouteDecision{Action: pb.RouteDecision_ACTION_REJECT, Code: 403, Reason: "Premium numbers barred"}, nil
	}
	i := r.next(req.CallId, strings.HasPrefix(req.Context, "failover"))
	if i >= len(r.carriers) {
		return &pb.RouteDecision{Action: pb.RouteDecision_ACTION_REJECT, Code: 503, Reason: "No carrier left"}, nil
	}
	c := r.carriers[i]
	return &pb.RouteDecision{
		Action:      pb.RouteDecision_ACTION_RELAY,
		Destination: c[1],
		AddHeaders:  []*pb.Header{{Name: "X-Carrier", Value: c[0]}},
	}, nil
}

type carrierList [][2]string

func (l *carrierList) String() string { return fmt.Sprint(*l) }
func (l *carrierList) Set(v string) error {
	name, uri, ok := strings.Cut(v, "=")
	if !ok {
		return fmt.Errorf("NAME=URI")
	}
	*l = append(*l, [2]string{name, uri})
	return nil
}

func router(args []string) {
	fs := flag.NewFlagSet("router", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:50052", "address to serve on")
	var carriers carrierList
	fs.Var(&carriers, "carrier", "a carrier NAME=URI, in order of preference (repeat)")
	_ = fs.Parse(args)
	if len(carriers) == 0 {
		carriers = carrierList{{"carrier-a", "sip:10.0.0.5:5060"}, {"carrier-b", "sip:10.0.0.6:5060"}}
	}
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		fail(err)
	}
	s := grpc.NewServer()
	pb.RegisterRouterServer(s, &Router{carriers: carriers, tries: map[string]tried{}})
	fmt.Printf("router listening on %s\n", *listen)
	if err := s.Serve(lis); err != nil {
		fail(err)
	}
}
