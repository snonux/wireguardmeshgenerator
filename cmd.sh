#!/bin/sh
set -x
sudo systemctl reload wg-quick@wg0.service
sudo wg show

rm $0
