KAT_FOLDER = ../../KATs
LOG_FOLDER = ../../logs

all: mac asymmetric sha symmetric signature ae disk kdf drbg kem

signature:
	python3 -u check-signature.py $(KAT_FOLDER)/signature/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.signature.txt

mac:
	python3 -u check-mac.py $(KAT_FOLDER)/mac/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.mac.txt

asymmetric:
	python3 -u check-asymmetric-encryption.py $(KAT_FOLDER)/asymmetric-encryption/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.asymmetric-encryption.txt

sha:
	python3 -u check-sha.py $(KAT_FOLDER)/sha/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.sha.txt

symmetric:
	python3 -u check-symmetric-encryption.py $(KAT_FOLDER)/symmetric-encryption/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.symmetric-encryption.txt

ae:
	python3 -u check-ae.py $(KAT_FOLDER)/ae/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.ae.txt

disk:
	python3 -u check-disk-encryption.py $(KAT_FOLDER)/disk-encryption/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.disk-encryption.txt

kdf:
	python3 -u check-kdf.py $(KAT_FOLDER)/kdf/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.kdf.txt

drbg:
	python3 -u check-drbg.py $(KAT_FOLDER)/drbg/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.drbg.txt

kem:
	python3 -u check-kem.py $(KAT_FOLDER)/kem/*.json | tee $(LOG_FOLDER)/logs.pycryptodome.kem.txt

clean:
	rm logs.*.txt
