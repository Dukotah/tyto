package main

// `tyto approvals` — the OUT-OF-BAND half of the durable approval queue (items
// D1/A6). The driver's gate writes a persisted request; this command is how the
// owner reads and clears it from a different terminal, or a different day, with
// the driver dead. Clearing a request here does not run anything: the next time
// the action is attempted, the Scope Guard is re-evaluated from scratch and only
// then is the approval spent. This command can therefore never make something
// runnable that the guard would refuse.

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/approval"
)

type approvalsOptions struct {
	queuePath string
	by        string
	note      string
	all       bool
}

func newApprovalsCmd() *cobra.Command {
	o := &approvalsOptions{}
	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "Read and clear the durable approval queue out-of-band",
		Long: "The approval queue holds every action the Scope Guard gated for human\n" +
			"sign-off, as a persisted record: who asked, the exact request, why it is\n" +
			"gated, its blast radius, and who cleared it. Answer once here and the\n" +
			"driver picks the decision up when it next attempts the action — even if\n" +
			"it was killed mid-gate and reconnected as a new process.\n\n" +
			"Clearing a request authorizes ONE execution and is spent when the action\n" +
			"runs. The guard is still re-evaluated at execution time; an approval can\n" +
			"never clear a denial.",
	}
	f := cmd.PersistentFlags()
	f.StringVar(&o.queuePath, "queue", "", "approval queue file (default: <engagement-id>.approvals.json)")
	f.StringVar(&o.by, "by", "", "who is making this decision (recorded; default \"operator\")")
	f.StringVar(&o.note, "note", "", "why (recorded alongside the decision)")

	list := &cobra.Command{
		Use:   "list",
		Short: "Show the requests waiting on you",
		Args:  cobra.NoArgs,
		RunE:  o.list,
	}
	list.Flags().BoolVar(&o.all, "all", false, "include already-decided and spent records")

	cmd.AddCommand(
		list,
		&cobra.Command{Use: "show <id>", Short: "Show one request in full", Args: cobra.ExactArgs(1), RunE: o.show},
		&cobra.Command{Use: "approve <id>", Short: "Clear one gated action (authorizes one execution)", Args: cobra.ExactArgs(1), RunE: o.approve},
		&cobra.Command{Use: "deny <id>", Short: "Refuse one gated action (the driver is told no, not re-prompted)", Args: cobra.ExactArgs(1), RunE: o.deny},
		&cobra.Command{Use: "questions", Short: "Show the operator questions the driver is blocked on", Args: cobra.NoArgs, RunE: o.questions},
		o.newAnswerCmd(),
	)
	return cmd
}

func (o *approvalsOptions) open() (*approval.Queue, error) {
	if strings.TrimSpace(o.queuePath) == "" {
		return nil, fmt.Errorf("--queue is required (the engagement's approvals file, e.g. ENG-001.approvals.json)")
	}
	return approval.Open(o.queuePath)
}

func (o *approvalsOptions) list(cmd *cobra.Command, _ []string) error {
	q, err := o.open()
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	recs := q.Pending()
	if o.all {
		recs = q.All()
	}
	if len(recs) == 0 {
		if o.all {
			fmt.Fprintln(out, "the approval queue is empty.")
		} else {
			fmt.Fprintln(out, "nothing is waiting on you.")
		}
		return nil
	}
	for _, r := range recs {
		fmt.Fprint(out, approval.Justify(r))
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "%d record(s). Clear one with: tyto approvals approve <id> --queue %s\n", len(recs), o.queuePath)
	return nil
}

func (o *approvalsOptions) show(cmd *cobra.Command, args []string) error {
	q, err := o.open()
	if err != nil {
		return err
	}
	r, ok := q.Get(args[0])
	if !ok {
		return fmt.Errorf("no approval request %q in %s", args[0], o.queuePath)
	}
	fmt.Fprint(cmd.OutOrStdout(), approval.Justify(r))
	return nil
}

func (o *approvalsOptions) approve(cmd *cobra.Command, args []string) error {
	return o.decide(cmd.OutOrStdout(), args[0], true)
}

func (o *approvalsOptions) deny(cmd *cobra.Command, args []string) error {
	return o.decide(cmd.OutOrStdout(), args[0], false)
}

func (o *approvalsOptions) decide(out io.Writer, id string, approve bool) error {
	q, err := o.open()
	if err != nil {
		return err
	}
	r, err := q.Decide(id, o.by, approve, o.note)
	if err != nil {
		return err
	}
	fmt.Fprint(out, approval.Justify(r))
	if approve {
		fmt.Fprintln(out, "\nRecorded. The next attempt at this exact action will run it once; the guard is re-checked then.")
	} else {
		fmt.Fprintln(out, "\nRecorded. The driver will be told this was refused instead of asking again.")
	}
	return nil
}

func (o *approvalsOptions) questions(cmd *cobra.Command, _ []string) error {
	q, err := o.open()
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	open := q.OpenQuestions()
	if len(open) == 0 {
		fmt.Fprintln(out, "the driver is not waiting on any answer.")
		return nil
	}
	for _, rec := range open {
		fmt.Fprintf(out, "QUESTION %s [%s] asked by %s at %s\n  %s\n", rec.ID, rec.Kind, rec.AskedBy, rec.AskedAt.Format("2006-01-02T15:04:05Z"), rec.Question)
		if rec.Context != "" {
			fmt.Fprintf(out, "  context: %s\n", rec.Context)
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "%d open question(s). Answer with: tyto approvals answer <id> \"<answer>\" --queue %s\n", len(open), o.queuePath)
	return nil
}

func (o *approvalsOptions) newAnswerCmd() *cobra.Command {
	var secret bool
	cmd := &cobra.Command{
		Use:   "answer <id> <answer>",
		Short: "Answer a question the driver is blocked on (item A9)",
		Long: "Record the operator's answer to a structured question the driver asked\n" +
			"instead of inventing one. The answer is stored in the 0600 queue file and\n" +
			"handed to the driver the next time it polls the question; with --secret it\n" +
			"is never written to the audit log in plaintext, only as a redacted handle.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			q, err := o.open()
			if err != nil {
				return err
			}
			rec, err := q.Answer(args[0], args[1], o.by, secret)
			if err != nil {
				return err
			}
			shown := rec.Answer
			if rec.AnswerSecret {
				shown = "(secret — stored, not displayed)"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "answered %s by %s: %s\n", rec.ID, rec.AnsweredBy, shown)
			return nil
		},
	}
	cmd.Flags().BoolVar(&secret, "secret", false, "the answer is a credential: keep it out of the audit log in plaintext")
	return cmd
}
