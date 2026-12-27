package main

import (
	"os"

	"gopkg.in/yaml.v3"
)

func configShowCmd(args []string) error {
	cfg, err := loadConfig(args)
	if err != nil {
		return err
	}
	out := *cfg
	if out.Admin.Password != "" {
		out.Admin.Password = "<redacted>"
	}
	if out.Admin.PasswordHash != "" {
		out.Admin.PasswordHash = "<Argon2id PHC hash redacted>"
	}
	b, err := yaml.Marshal(&out)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}
