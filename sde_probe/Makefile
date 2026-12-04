obj-m := sde_probe.o

KDIR ?= /opt/ddk/kdir/android12-5.10

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
