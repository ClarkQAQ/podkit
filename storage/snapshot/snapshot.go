// Package snapshot encodes resumable guest machine images.
package snapshot

import (
	"bytes"
	"errors"
	"io"
)

const magic = "UNKGOSNP\x01"

type Image struct{ body []byte }

func Decode(b []byte) (*Image, error) {
	if !bytes.HasPrefix(b, []byte(magic)) || len(b) == len(magic) {
		return nil, errors.New("invalid snapshot format")
	}
	return &Image{bytes.Clone(b[len(magic):])}, nil
}
func Save(write func(io.Writer) error) (*Image, error) {
	var b bytes.Buffer
	if err := write(&b); err != nil {
		return nil, err
	}
	return &Image{b.Bytes()}, nil
}
func (i *Image) Reader() io.Reader { return bytes.NewReader(i.body) }
func (i *Image) Encode(w io.Writer) error {
	if _, err := io.WriteString(w, magic); err != nil {
		return err
	}
	_, err := io.Copy(w, i.Reader())
	return err
}
