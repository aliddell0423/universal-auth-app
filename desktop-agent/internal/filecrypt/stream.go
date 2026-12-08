package filecrypt

import (
	"bufio"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	recordData       = 0
	recordFinal      = 1
	recordHeaderSize = 5
	maxRecords       = uint64(1) << 40
)

type encWriter struct {
	ctx     context.Context
	w       io.Writer
	aead    cipher.AEAD
	aad     []byte
	nonce   []byte
	counter uint64
	buf     []byte
	out     []byte
	err     error
	closed  bool
}

func newEncWriter(ctx context.Context, w io.Writer, aead cipher.AEAD, header []byte) *encWriter {
	aad := make([]byte, len(header), len(header)+8+recordHeaderSize)
	copy(aad, header)
	return &encWriter{
		ctx:   ctx,
		w:     w,
		aead:  aead,
		aad:   aad,
		nonce: make([]byte, aead.NonceSize()),
		buf:   make([]byte, 0, ChunkSize),
		out:   make([]byte, 0, recordHeaderSize+ChunkSize+aead.Overhead()),
	}
}

func recordAAD(prefix []byte, counter uint64, recHeader []byte) []byte {
	aad := binary.BigEndian.AppendUint64(prefix, counter)
	return append(aad, recHeader...)
}

func setNonce(nonce []byte, counter uint64) {
	clear(nonce)
	binary.BigEndian.PutUint64(nonce[len(nonce)-8:], counter)
}

func (e *encWriter) seal(kind byte, pt []byte) error {
	if err := e.ctx.Err(); err != nil {
		return err
	}
	if e.counter >= maxRecords {
		return ErrLimitExceeded
	}
	rh := make([]byte, recordHeaderSize)
	rh[0] = kind
	binary.BigEndian.PutUint32(rh[1:], uint32(len(pt)+e.aead.Overhead()))
	setNonce(e.nonce, e.counter)
	out := append(e.out[:0], rh...)
	out = e.aead.Seal(out, e.nonce, pt, recordAAD(e.aad, e.counter, rh))
	e.out = out[:0]
	e.counter++
	_, err := e.w.Write(out)
	return err
}

func (e *encWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	if e.closed {
		return 0, errors.New("filecrypt: write after close")
	}
	written := 0
	for len(p) > 0 {
		n := copy(e.buf[len(e.buf):cap(e.buf)], p)
		e.buf = e.buf[:len(e.buf)+n]
		p = p[n:]
		written += n
		if len(e.buf) == cap(e.buf) {
			if err := e.seal(recordData, e.buf); err != nil {
				e.err = err
				return written, err
			}
			e.buf = e.buf[:0]
		}
	}
	return written, nil
}

func (e *encWriter) Close() error {
	if e.err != nil {
		return e.err
	}
	if e.closed {
		return nil
	}
	e.closed = true
	if len(e.buf) > 0 {
		if err := e.seal(recordData, e.buf); err != nil {
			e.err = err
			return err
		}
		e.buf = e.buf[:0]
	}
	if err := e.seal(recordFinal, nil); err != nil {
		e.err = err
		return err
	}
	return nil
}

type decReader struct {
	ctx     context.Context
	r       *bufio.Reader
	aead    cipher.AEAD
	aad     []byte
	nonce   []byte
	counter uint64
	ct      []byte
	pt      []byte
	off     int
	done    bool
	err     error
}

func newDecReader(ctx context.Context, r *bufio.Reader, aead cipher.AEAD, header []byte) *decReader {
	aad := make([]byte, len(header), len(header)+8+recordHeaderSize)
	copy(aad, header)
	return &decReader{
		ctx:   ctx,
		r:     r,
		aead:  aead,
		aad:   aad,
		nonce: make([]byte, aead.NonceSize()),
		ct:    make([]byte, ChunkSize+aead.Overhead()),
		pt:    make([]byte, 0, ChunkSize),
	}
}

func (d *decReader) Read(p []byte) (int, error) {
	for d.off >= len(d.pt) {
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			return 0, io.EOF
		}
		if err := d.next(); err != nil {
			d.err = err
			return 0, err
		}
	}
	n := copy(p, d.pt[d.off:])
	d.off += n
	return n, nil
}

func (d *decReader) next() error {
	if err := d.ctx.Err(); err != nil {
		return err
	}
	if d.counter >= maxRecords {
		return ErrLimitExceeded
	}
	rh := make([]byte, recordHeaderSize)
	if _, err := io.ReadFull(d.r, rh); err != nil {
		return truncErr(err)
	}
	overhead := d.aead.Overhead()
	kind := rh[0]
	ctLen := int(binary.BigEndian.Uint32(rh[1:]))
	switch kind {
	case recordData:
		if ctLen <= overhead || ctLen > ChunkSize+overhead {
			return fmt.Errorf("%w: invalid record length", ErrAuthentication)
		}
	case recordFinal:
		if ctLen != overhead {
			return fmt.Errorf("%w: invalid final record", ErrAuthentication)
		}
	default:
		return fmt.Errorf("%w: invalid record type", ErrAuthentication)
	}
	ct := d.ct[:ctLen]
	if _, err := io.ReadFull(d.r, ct); err != nil {
		return truncErr(err)
	}
	setNonce(d.nonce, d.counter)
	pt, err := d.aead.Open(d.pt[:0], d.nonce, ct, recordAAD(d.aad, d.counter, rh))
	if err != nil {
		return ErrAuthentication
	}
	d.counter++
	d.pt = pt
	d.off = 0
	if kind == recordFinal {
		if _, err := d.r.ReadByte(); err == nil {
			return fmt.Errorf("%w: trailing data after final record", ErrAuthentication)
		} else if err != io.EOF {
			return err
		}
		d.done = true
	}
	return nil
}

func truncErr(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return fmt.Errorf("%w: archive truncated", ErrAuthentication)
	}
	return err
}
