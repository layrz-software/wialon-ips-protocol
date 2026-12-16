.PHONY: run
run:
	go run . -port 25533

# Run the device client: make client ADDR=host:port ID=unit-id [IMAGE=photo.jpg]
.PHONY: client
client:
	@test -n "$(ADDR)" || { echo "usage: make client ADDR=host:port ID=unit-id [IMAGE=photo.jpg]"; exit 1; }
	@test -n "$(ID)" || { echo "usage: make client ADDR=host:port ID=unit-id [IMAGE=photo.jpg]"; exit 1; }
	go run . client -addr $(ADDR) -id $(ID) $(if $(IMAGE),-image $(IMAGE),)
