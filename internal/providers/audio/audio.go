// Package audio implements the spoken-digit challenge provider using
// pre-generated eSpeak NG samples embedded in the binary.
package audio

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"strings"
	"sync"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

//go:embed samples/*/*.wav
var sampleFS embed.FS

const (
	sampleRate   = 16000
	targetPeak   = 0.9
	noiseRel     = 0.0251 // about -32 dB relative to the normalized peak
	bytesPerClip = 10
)

// Provider implements providers.Provider for audio challenges.
type Provider struct {
	mu    sync.RWMutex
	cache map[string][10][]int16
}

var _ providers.Provider = (*Provider)(nil)

// New returns a new audio provider.
func New() *Provider { return &Provider{cache: map[string][10][]int16{}} }

// Type returns the provider identifier.
func (*Provider) Type() string { return domain.ProviderAudio }

type publicPayload struct {
	Audio    string `json:"audio"`
	Language string `json:"language"`
	Length   int    `json:"length"`
	Prompt   string `json:"prompt"`
}

type secretPayload struct {
	Code string `json:"code"`
}

func supportedLanguage(lang string) bool {
	for _, l := range domain.AudioLanguages {
		if l == lang {
			return true
		}
	}
	return false
}

func (p *Provider) loadLanguage(lang string) (*[10][]int16, error) {
	if !supportedLanguage(lang) {
		return nil, fmt.Errorf("audio: unsupported language %q", lang)
	}
	p.mu.RLock()
	if v, ok := p.cache[lang]; ok {
		p.mu.RUnlock()
		return &v, nil
	}
	p.mu.RUnlock()

	var clips [10][]int16
	for d := 0; d < bytesPerClip; d++ {
		data, err := sampleFS.ReadFile(fmt.Sprintf("samples/%s/%d.wav", lang, d))
		if err != nil {
			return nil, fmt.Errorf("audio: missing sample for %s/%d: %w", lang, d, err)
		}
		pcm, err := decodeWAV(data)
		if err != nil {
			return nil, fmt.Errorf("audio: invalid sample for %s/%d: %w", lang, d, err)
		}
		if len(pcm) == 0 {
			return nil, fmt.Errorf("audio: empty sample for %s/%d", lang, d)
		}
		clips[d] = pcm
	}
	p.mu.Lock()
	if p.cache == nil {
		p.cache = map[string][10][]int16{}
	}
	p.cache[lang] = clips
	p.mu.Unlock()
	return &clips, nil
}

// Create builds a noisy concatenation of digit voice samples.
func (p *Provider) Create(ctx context.Context, in providers.CreateInput) (*providers.CreateResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg := in.Config.Audio
	clips, err := p.loadLanguage(cfg.Language)
	if err != nil {
		return nil, err
	}
	length := cfg.Length
	if length < 4 {
		length = 4
	}
	if length > 8 {
		length = 8
	}
	if in.Strength == providers.StrengthStrong && length < 8 {
		length++
	}

	code := make([]byte, length)
	for i := range code {
		n, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return nil, fmt.Errorf("audio: random digit: %w", err)
		}
		code[i] = byte('0' + n.Int64())
	}

	// Build normalized float speech with gaps between clips.
	speech := make([]float64, 0, length*8000)
	maxAbs := 0.0
	for i, c := range code {
		if i > 0 {
			gapMS := 50 + mrand.IntN(41)
			gap := sampleRate * gapMS / 1000
			speech = append(speech, make([]float64, gap)...)
		}
		gain := 0.85 + mrand.Float64()*0.15
		clip := clips[int(c-'0')]
		for _, s := range clip {
			v := float64(s) * gain
			if a := math.Abs(v); a > maxAbs {
				maxAbs = a
			}
			speech = append(speech, v)
		}
	}
	if maxAbs == 0 {
		return nil, errors.New("audio: samples contain only silence")
	}
	scale := targetPeak * 32767 / maxAbs
	noiseAmp := noiseRel * targetPeak * 32767

	pcm := make([]int16, len(speech))
	for i, v := range speech {
		out := v*scale + (mrand.Float64()*2-1)*noiseAmp
		r := math.Round(out)
		if r > 32767 {
			r = 32767
		}
		if r < -32768 {
			r = -32768
		}
		pcm[i] = int16(r)
	}

	wav := encodeWAV(pcm)
	pub := publicPayload{
		Audio:    "data:audio/wav;base64," + base64.StdEncoding.EncodeToString(wav),
		Language: cfg.Language,
		Length:   length,
		Prompt:   "Listen and type the digits you hear",
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts < 1 {
		maxAttempts = 3
	}
	return &providers.CreateResult{
		Public:      pub,
		Secret:      secretPayload{Code: string(code)},
		MaxAttempts: maxAttempts,
	}, nil
}

// Verify checks the digit string, ignoring spaces and hyphens.
func (*Provider) Verify(ctx context.Context, in providers.VerifyInput) (providers.VerifyResult, error) {
	if err := ctx.Err(); err != nil {
		return providers.VerifyResult{}, err
	}
	if in.Challenge == nil {
		return providers.VerifyResult{}, errors.New("audio: missing challenge")
	}
	var sec secretPayload
	if err := json.Unmarshal(in.Challenge.Payload, &sec); err != nil {
		return providers.VerifyResult{}, fmt.Errorf("audio: decode secret: %w", err)
	}
	if sec.Code == "" {
		return providers.VerifyResult{}, errors.New("audio: invalid secret payload")
	}
	raw := bytes.TrimSpace(in.Answer)
	if len(raw) == 0 || raw[0] != '"' {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	var answer string
	if err := json.Unmarshal(raw, &answer); err != nil {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	var cleaned strings.Builder
	for _, r := range answer {
		switch r {
		case ' ', '\t', '\n', '\r', '-':
			continue
		}
		if r < '0' || r > '9' {
			return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
		}
		cleaned.WriteRune(r)
		if cleaned.Len() > 32 {
			return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
		}
	}
	if cleaned.Len() == 0 {
		return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
	}
	if subtle.ConstantTimeCompare([]byte(cleaned.String()), []byte(sec.Code)) != 1 {
		return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
	}
	return providers.VerifyResult{Correct: true, Reason: "ok"}, nil
}

// decodeWAV extracts 16-bit mono PCM from a RIFF/WAVE file.
func decodeWAV(data []byte) ([]int16, error) {
	if len(data) < 12 || string(data[0:4]) != "RIFF" || string(data[8:12]) != "WAVE" {
		return nil, errors.New("not a RIFF/WAVE file")
	}
	off := 12
	var (
		fmtOK  bool
		pcm    []byte
		gotPCM bool
	)
	for off+8 <= len(data) {
		id := string(data[off : off+4])
		size := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		off += 8
		if size < 0 || off+size > len(data) {
			return nil, errors.New("truncated chunk")
		}
		body := data[off : off+size]
		switch id {
		case "fmt ":
			if len(body) < 16 {
				return nil, errors.New("short fmt chunk")
			}
			audioFormat := binary.LittleEndian.Uint16(body[0:2])
			channels := binary.LittleEndian.Uint16(body[2:4])
			rate := binary.LittleEndian.Uint32(body[4:8])
			bits := binary.LittleEndian.Uint16(body[14:16])
			if audioFormat != 1 || channels != 1 || rate != sampleRate || bits != 16 {
				return nil, fmt.Errorf("unsupported wav format (fmt=%d ch=%d rate=%d bits=%d)", audioFormat, channels, rate, bits)
			}
			fmtOK = true
		case "data":
			pcm = body
			gotPCM = true
		}
		off += size
		if size%2 == 1 && off < len(data) {
			off++
		}
	}
	if !fmtOK || !gotPCM {
		return nil, errors.New("missing fmt or data chunk")
	}
	out := make([]int16, len(pcm)/2)
	for i := range out {
		out[i] = int16(binary.LittleEndian.Uint16(pcm[2*i : 2*i+2]))
	}
	return out, nil
}

func encodeWAV(pcm []int16) []byte {
	dataLen := len(pcm) * 2
	out := make([]byte, 44+dataLen)
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(36+dataLen))
	copy(out[8:12], "WAVE")
	copy(out[12:16], "fmt ")
	binary.LittleEndian.PutUint32(out[16:20], 16)
	binary.LittleEndian.PutUint16(out[20:22], 1)
	binary.LittleEndian.PutUint16(out[22:24], 1)
	binary.LittleEndian.PutUint32(out[24:28], sampleRate)
	binary.LittleEndian.PutUint32(out[28:32], sampleRate*2)
	binary.LittleEndian.PutUint16(out[32:34], 2)
	binary.LittleEndian.PutUint16(out[34:36], 16)
	copy(out[36:40], "data")
	binary.LittleEndian.PutUint32(out[40:44], uint32(dataLen))
	for i, s := range pcm {
		binary.LittleEndian.PutUint16(out[44+2*i:44+2*i+2], uint16(s))
	}
	return out
}
