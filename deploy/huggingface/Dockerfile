# Hugging Face Space (Docker SDK): the Kavach console preview, stand-in scenes, no cluster needed.
# The Space serves it over HTTPS at https://$SPACE_HOST; --public-host accepts that one name and marks
# the session cookie Secure. Everything else is the public, signed release image, unchanged.
FROM ghcr.io/icemberg/kavach:0.8.1
EXPOSE 7860
ENTRYPOINT ["sh", "-c", "exec python -m kavach --config /app/deploy/config.json preview --host 0.0.0.0 --port 7860 --no-browser --public-host \"${HF_SPACE_HOST:-$SPACE_HOST}\""]
