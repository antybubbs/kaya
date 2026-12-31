import asyncio
import base64
from io import BytesIO
from pathlib import Path

from fastapi import HTTPException
from PIL import Image
import pytest
from starlette.datastructures import Headers, UploadFile

from app.core.totp import qr_code_data_uri
from app.routers import hardware_assets
from app.routers.hardware_assets import MAX_PHOTO_DIMENSION, process_photo, save_upload, validate_photo_upload

def test_asset_photo_detail_has_authenticated_controls_and_mobile_input():
    router = Path("app/routers/hardware_assets.py").read_text(encoding="utf-8")
    template = Path("app/templates/hardware_asset_detail.html").read_text(encoding="utf-8")
    migration = Path("migrations/versions/20260811_01_asset_photo_gallery.py").read_text(encoding="utf-8")
    assert "Image.open(BytesIO(data), formats=PHOTO_DECODERS[content_type])" in router
    assert "Image.open(BytesIO(data), formats=decoders)" in router
    assert "image.verify()" in router
    assert "MAX_PHOTO_DIMENSION = 1800" in router
    assert "ImageOps.exif_transpose" in router
    assert "MAX_PHOTO_COUNT = 5" in router
    assert "thumbnail_filename" in router
    assert "@router.post(\"/{asset_id}/photos\")" in router
    assert "@router.post(\"/{asset_id}/photos/{photo_id}/primary\")" in router
    assert "@router.post(\"/{asset_id}/photos/{photo_id}/delete\")" in router
    assert 'name="photos"' in template
    assert "multiple" in template
    assert 'accept="image/*"' in template
    assert "asset-photo-empty" in template
    assert "asset-photo-lightbox" in template
    assert '"hardware_asset_photos"' in migration
    assert "photo_filename" in migration
    assert "hardware_asset_photos_max_five" in migration


def test_asset_storage_paths_use_validated_asset_directory_helper():
    router = Path("app/routers/hardware_assets.py").read_text(encoding="utf-8")
    assert "def asset_upload_dir(asset_id: int" in router
    assert "path.relative_to(root)" in router
    assert "shutil.rmtree(asset_upload_dir(row.id), ignore_errors=True)" in router
    assert 'shutil.rmtree(Path(get_settings().upload_dir) / "hardware_assets" / str(asset_id)' not in router
    assert "stored_upload_path(asset_id, photo.storage_filename)" not in router
    assert "stored_upload_path(asset_id, filename)" not in router
    assert "stored_upload_path(asset_id, row.stored_filename)" not in router


def _image(fmt: str, size=(40, 30), mode="RGB") -> bytes:
    buffer = BytesIO()
    Image.new(mode, size, 0 if mode == "I" else (200, 80, 20)).save(buffer, format=fmt)
    return buffer.getvalue()


def _tiff() -> bytes:
    """A 32-bit signed integer TIFF: the image type the Pillow ImageMath advisory (CVE-2026-137940) relies on."""
    data = _image("TIFF", mode="I")
    with Image.open(BytesIO(data)) as image:  # Pillow would open it if Kaya did not restrict the decoder
        assert image.format == "TIFF" and image.mode == "I"
    return data


def _rejected(call, *args) -> str:
    with pytest.raises(HTTPException) as error:
        call(*args)
    assert error.value.status_code == 400
    return error.value.detail


@pytest.mark.parametrize(("name", "fmt", "content_type"), [
    ("photo.png", "PNG", "image/png"), ("photo.jpg", "JPEG", "image/jpeg"), ("photo.jpeg", "JPEG", "image/jpeg"),
    ("photo.gif", "GIF", "image/gif"), ("photo.webp", "WEBP", "image/webp"),
])
def test_permitted_photos_are_still_accepted_and_converted_to_webp(name, fmt, content_type):
    data = _image(fmt)
    assert validate_photo_upload(name, data) == content_type
    main, thumbnail = process_photo(data, content_type)
    for output in (main, thumbnail):
        with Image.open(BytesIO(output)) as image:
            assert image.format == "WEBP"


def test_large_photos_are_still_reduced_to_the_size_limit():
    main, _ = process_photo(_image("PNG", size=(MAX_PHOTO_DIMENSION + 400, 50)), "image/png")
    with Image.open(BytesIO(main)) as image:
        assert max(image.size) == MAX_PHOTO_DIMENSION


def test_tiff_files_are_never_decoded_however_they_are_presented():
    tiff = _tiff()
    assert "PNG, JPEG, GIF, or WebP" in _rejected(validate_photo_upload, "photo.tif", tiff)
    assert "does not match" in _rejected(validate_photo_upload, "photo.png", tiff)
    # Content that passes the magic-byte check is still only parsed by the declared format's decoder.
    disguised = b"\x89PNG\r\n\x1a\n" + tiff
    assert "not a valid image" in _rejected(validate_photo_upload, "photo.png", disguised)
    for content_type in ("image/png", "image/jpeg", "image/gif", "image/webp"):
        assert "could not be processed" in _rejected(process_photo, tiff, content_type)
    assert "PNG, JPEG, GIF, or WebP" in _rejected(process_photo, tiff, "image/tiff")


def test_a_photo_is_decoded_only_as_its_own_type():
    jpeg = _image("JPEG")
    assert "could not be processed" in _rejected(process_photo, jpeg, "image/png")
    assert "could not be processed" in _rejected(process_photo, _image("GIF"), "image/webp")


@pytest.mark.parametrize(("name", "data"), [
    ("photo.png", b"\x89PNG\r\n\x1a\n" + b"not really an image" * 4),
    ("photo.jpg", _image("JPEG")[:40]),
    ("photo.gif", b"GIF89a" + b"\0" * 10),
    ("photo.webp", b"RIFF\x10\0\0\0WEBPVP8 broken"),
])
def test_malformed_photos_are_refused(name, data):
    assert "not a valid image" in _rejected(validate_photo_upload, name, data)


def test_the_upload_size_limit_still_applies_before_any_decoding(monkeypatch):
    limit = hardware_assets.get_settings().max_upload_mb * 1024 * 1024
    monkeypatch.setattr(hardware_assets, "validate_photo_upload", lambda *args: pytest.fail("decoded an oversized upload"))
    upload = UploadFile(BytesIO(b"\x89PNG\r\n\x1a\n" + b"\0" * limit), filename="photo.png", headers=Headers({"content-type": "image/png"}))
    with pytest.raises(HTTPException) as error:
        asyncio.run(save_upload(upload, 1, "photo", image_only=True))
    assert error.value.status_code == 413


def test_totp_qr_codes_are_still_generated_as_png():
    uri = qr_code_data_uri("otpauth://totp/Kaya:user@example.invalid?secret=JBSWY3DPEHPK3PXP&issuer=Kaya")
    assert uri.startswith("data:image/png;base64,")
    with Image.open(BytesIO(base64.b64decode(uri.split(",", 1)[1])), formats=("PNG",)) as image:
        assert image.format == "PNG" and image.size[0] == image.size[1] > 0
