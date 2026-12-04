obj-m := minmod.o

# DDK 容器里内核源码/构建目录
KDIR ?= /opt/ddk/kdir/android12-5.10

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
