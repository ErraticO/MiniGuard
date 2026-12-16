"""Detection package exports."""

from miniguard.detection.base import DecodedSlice, Detector, EvasionDecoder, InspectionError
from miniguard.detection.dictionary import ExactDictionaryDetector
from miniguard.detection.formats import FormatDetector, phone_backend_name
from miniguard.detection.password import PasswordFieldDetector
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.detection.secrets import SecretDetector

__all__ = [
    "DecodedSlice",
    "DetectionPipeline",
    "Detector",
    "EvasionDecoder",
    "ExactDictionaryDetector",
    "FormatDetector",
    "InspectionError",
    "PasswordFieldDetector",
    "SecretDetector",
    "phone_backend_name",
]
