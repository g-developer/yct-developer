package plans

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
)

type Store struct{ tx *sql.Tx }
type Input struct{ IdempotencyKey, RecordID, Owner, Currency, Amount, End string }

var ErrIdempotencyConflict = errors.New("request payload differs")

func (s *Store) Rename(ctx context.Context, in Input) error {
	_, err := s.tx.ExecContext(ctx, "UPDATE work_items SET owner=$1 WHERE idempotency_key=$2", in.Owner, in.IdempotencyKey)
	return err
}
func (s *Store) Archive(ctx context.Context, IdempotencyKey string) error {
	_, err := s.tx.ExecContext(ctx, "UPDATE work_items SET state='done' WHERE idempotency_key=$1", IdempotencyKey)
	return err
}
func (s *Store) MissingGuard(ctx context.Context, IdempotencyKey string, in Input) error {
	// The request carries an optional key. This path does not consume it.
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) TraceOnly(ctx context.Context, in Input) error {
	log.Printf("received request %s", in.IdempotencyKey)
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}

func traceRequest(in Input) { log.Printf("request: %s", in.IdempotencyKey) }

type traceSink struct{}

func (traceSink) record(ctx context.Context, in Input) error { traceRequest(in); return nil }

type receiptSink struct{ tx *sql.Tx }

func (r receiptSink) record(ctx context.Context, in Input) error {
	_, err := r.tx.ExecContext(ctx, "UPDATE work_items SET owner=$1 WHERE idempotency_key=$2", in.Owner, in.IdempotencyKey)
	return err
}

func withinTx(ctx context.Context, tx *sql.Tx, apply func(context.Context, *sql.Tx) error) error {
	return apply(ctx, tx)
}
func evaluateLeg(ctx context.Context, tx *sql.Tx, in Input, oldKey, oldPayload string) error {
	if oldKey == in.IdempotencyKey {
		if oldPayload != in.Amount {
			return ErrIdempotencyConflict
		}
		return nil
	}
	_, err := tx.ExecContext(ctx, "UPDATE work_items SET idempotency_key=$1,amount=$2 WHERE ticket=$3", in.IdempotencyKey, in.Amount, in.RecordID)
	return err
}
func (s *Store) LogLiteralOnly(ctx context.Context, in Input) error {
	log.Printf("idempotency_key=%s", in.RecordID)
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) DerivedLogOnly(ctx context.Context, in Input) error {
	receipt := fmt.Sprintf("plan:%s", in.IdempotencyKey)
	log.Print(receipt)
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) ValidateOnly(ctx context.Context, in Input) error {
	if in.IdempotencyKey == "" || strings.ContainsRune(in.IdempotencyKey, 0) {
		return errors.New("invalid key")
	}
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) UnusedLocal(ctx context.Context, in Input) error {
	key := in.IdempotencyKey
	_ = key
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) HelperTraceOnly(ctx context.Context, in Input) error {
	traceRequest(in)
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) DiscardedSQL(ctx context.Context, in Input) error {
	_ = "SELECT idempotency_key FROM work_items WHERE ticket=$1"
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) LogSQLAlias(ctx context.Context, in Input) error {
	const q = "SELECT idempotency_key FROM work_items WHERE ticket=$1"
	alias := q
	log.Print(alias)
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) OverwrittenRead(ctx context.Context, in Input) error {
	ticket := in.IdempotencyKey
	ticket = in.RecordID
	var seen string
	if err := s.tx.QueryRowContext(ctx, "SELECT owner FROM work_items WHERE ticket=$1", ticket).Scan(&seen); err != nil {
		return err
	}
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) CapturedOverwrite(ctx context.Context, in Input) error {
	ticket := in.IdempotencyKey
	read := func() error {
		var seen string
		return s.tx.QueryRowContext(ctx, "SELECT owner FROM work_items WHERE ticket=$1", ticket).Scan(&seen)
	}
	ticket = in.RecordID
	if err := read(); err != nil {
		return err
	}
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) ForeignCollision(ctx context.Context, in Input) error {
	observer := traceSink{}
	if err := observer.record(ctx, in); err != nil {
		return err
	}
	_, err := s.tx.ExecContext(ctx, "INSERT INTO work_items (owner) VALUES ($1)", in.Owner)
	return err
}
func (s *Store) NoRead(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	return nil
}
func (s *Store) OmitOwner(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if currency != in.Currency || amount != in.Amount || end != in.End {
			return ErrIdempotencyConflict
		}
	}
	return nil
}
func (s *Store) OmitCurrency(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || amount != in.Amount || end != in.End {
			return ErrIdempotencyConflict
		}
	}
	return nil
}
func (s *Store) OmitAmount(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || currency != in.Currency || end != in.End {
			return ErrIdempotencyConflict
		}
	}
	return nil
}
func (s *Store) OmitEnd(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || currency != in.Currency || amount != in.Amount {
			return ErrIdempotencyConflict
		}
	}
	return nil
}
func (s *Store) WrongTable(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM old_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || currency != in.Currency || amount != in.Amount || end != in.End {
			return ErrIdempotencyConflict
		}
	}
	return nil
}
func (s *Store) WrongKeyColumn(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE owner=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || currency != in.Currency || amount != in.Amount || end != in.End {
			return ErrIdempotencyConflict
		}
	}
	return nil
}
func (s *Store) WrongKeyArgument(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", in.RecordID).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || currency != in.Currency || amount != in.Amount || end != in.End {
			return ErrIdempotencyConflict
		}
	}
	return nil
}
func (s *Store) WrongError(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || currency != in.Currency || amount != in.Amount || end != in.End {
			return errors.New("different result")
		}
	}
	return nil
}
func (s *Store) SwallowConflict(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || currency != in.Currency || amount != in.Amount || end != in.End {
			return nil
		}
	}
	return nil
}
func (s *Store) ScanReadback(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.IdempotencyKey
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || currency != in.Currency || amount != in.Amount || end != in.End {
			return ErrIdempotencyConflict
		}
	}
	return nil
}
func (s *Store) CreateInvestmentPlan(ctx context.Context, in Input) error {
	const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
	query := insert
	keyed := in.IdempotencyKey != ""
	if keyed {
		query += " ON CONFLICT (ticket) DO NOTHING"
	}
	ticket := in.RecordID
	if keyed {
		ticket = fmt.Sprintf("plan:%s:%s", in.Owner, in.IdempotencyKey)
	}
	_, err := s.tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
	if err != nil {
		return err
	}
	if keyed {
		var owner, currency, amount, end string
		if err := s.tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
			return err
		}
		if owner != in.Owner || currency != in.Currency || amount != in.Amount || end != in.End {
			return ErrIdempotencyConflict
		}
	}
	return nil
}
func (s *Store) CapturedDerivedKey(ctx context.Context, in Input) error {
	ticket := in.RecordID
	keyed := in.IdempotencyKey != ""
	if keyed {
		ticket = fmt.Sprintf("plan:%s:%s", in.Owner, in.IdempotencyKey)
	}
	return withinTx(ctx, s.tx, func(ctx context.Context, tx *sql.Tx) error {
		const insert = "INSERT INTO plan_receipts (ticket,owner,currency,amount,end_date) VALUES ($1,$2,$3,$4,$5)"
		query := insert
		if keyed {
			query += " ON CONFLICT (ticket) DO NOTHING"
		}
		_, err := tx.ExecContext(ctx, query, ticket, in.Owner, in.Currency, in.Amount, in.End)
		if err != nil {
			return err
		}
		if keyed {
			var owner, currency, amount, end string
			if err := tx.QueryRowContext(ctx, "SELECT owner,currency,amount,end_date FROM plan_receipts WHERE ticket=$1", ticket).Scan(&owner, &currency, &amount, &end); err != nil {
				return err
			}
			if owner != in.Owner || currency != in.Currency || amount != in.Amount || end != in.End {
				return ErrIdempotencyConflict
			}
		}
		return nil
	})
}
func (s *Store) EvaluateTrancheLeg(ctx context.Context, in Input) error {
	return withinTx(ctx, s.tx, func(ctx context.Context, tx *sql.Tx) error {
		var prev, amount string
		if err := tx.QueryRowContext(ctx, "SELECT idempotency_key,amount FROM work_items WHERE ticket=$1 FOR UPDATE", in.RecordID).Scan(&prev, &amount); err != nil {
			return err
		}
		return evaluateLeg(ctx, tx, in, prev, amount)
	})
}
func (s *Store) EvaluateTrancheLegValidated(ctx context.Context, in Input) error {
	if strings.ContainsRune(in.IdempotencyKey, 0) {
		return errors.New("invalid key")
	}
	return withinTx(ctx, s.tx, func(ctx context.Context, tx *sql.Tx) error {
		var prev, amount string
		if err := tx.QueryRowContext(ctx, "SELECT idempotency_key,amount FROM work_items WHERE ticket=$1 FOR UPDATE", in.RecordID).Scan(&prev, &amount); err != nil {
			return err
		}
		return evaluateLeg(ctx, tx, in, prev, amount)
	})
}
