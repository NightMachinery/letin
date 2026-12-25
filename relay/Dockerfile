# The relay alone: no shell, no tools, no other files.
FROM scratch
COPY letin /letin
COPY --chown=65532:65532 data /data
USER 65532:65532
VOLUME /data
EXPOSE 7022
ENTRYPOINT ["/letin", "relay", "serve", "--dir", "/data", "--listen", ":7022"]
