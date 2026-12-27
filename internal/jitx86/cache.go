package jitx86

import (
	"sync"

	"github.com/ClarkQAQ/podkit/internal/jit"
)

// Cache owns the immutable translations of one multi-CPU VM. Dispatch,
// visit counts and host data addresses remain private to an execution slot.
// Only compilation takes the lock. Published entries never move or change
// permissions while another slot can be running.
type Cache struct {
	mu    sync.Mutex
	arena jit.Arena
	pages map[uint64]*codePage
	count int
}

func (s *Cache) Engine() *Engine { return &Engine{shared: s} }
func (s *Cache) Close() {
	s.arena.Close()
	s.pages = nil
	s.count = 0
}

func (s *Cache) compile(e *Engine, m Memory, pc uint64, b *block, visits *[4096]uint8) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.arena.Shareable() {
		return false
	}
	base := pc &^ 4095
	data := m.FetchPage(base)
	if data == nil {
		return false
	}
	page := s.pages[base]
	for page != nil && page.data != *data {
		page = page.next
	}
	if page == nil {
		if s.count >= pageLimit || s.arena.Full() {
			return false
		}
		if s.pages == nil {
			s.pages = make(map[uint64]*codePage)
		}
		page = &codePage{data: *data, next: s.pages[base], offsets: make(map[uint16]block)}
		s.pages[base] = page
		s.count++
	}
	off := uint16(pc & 4095)
	if saved, ok := page.offsets[off]; ok {
		*b = saved
		return true
	}
	if s.arena.Full() {
		return false
	}
	e.compile(page, pc, b, &s.arena, visits)
	page.offsets[off] = *b
	return true
}
