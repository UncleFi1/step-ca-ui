package handlers

import (
	"encoding/json"
	"log"
	"net/http"
)

func (h *Handler) Provisioners(w http.ResponseWriter, r *http.Request) {
	var provs []map[string]interface{}
	out, err := runStep(stepQueryTimeout, "ca", "provisioner", "list",
		"--ca-url", h.cfg.CAURL,
		"--root", h.cfg.RootCert)
	if err == nil {
		err = json.Unmarshal([]byte(out), &provs)
	}
	data := h.base(w, r, "prov")
	if err != nil {
		log.Printf("provisioner list: %v", err)
		addMsg(data, "err", "Не удалось получить список от CA: "+err.Error())
	}
	data["Provisioners"] = provs
	data["CAURL"] = h.cfg.CAURL
	data["RootCert"] = h.cfg.RootCert
	data["Provisioner"] = h.cfg.Provisioner
	h.render(w, "provisioners", data)
}
