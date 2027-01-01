package retained

import (
	"encoding/json"
	"github.com/stanimirivanov/deployment-primitives/strictjson"
	"strconv"
)

func Decode(raw []byte) (map[string]any, error) {
	return strictjson.DecodeObjectWithNumberCheck(raw, strictjson.Limits{MaxBytes: 16 << 20, MaxDepth: 128}, func(n json.Number) bool {
		_, err := strconv.ParseFloat(string(n), 64)
		return err == nil
	})
}
