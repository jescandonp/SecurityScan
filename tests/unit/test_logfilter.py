import logging

from warscan.logfilter import SanitizingFilter
from warscan.masking import SecretRegistry


def test_filter_masks_message_args_and_exceptions(caplog):
    reg = SecretRegistry({"valorUltraSecreto"})
    logger = logging.getLogger("t.logfilter")
    flt = SanitizingFilter(reg)
    caplog.handler.addFilter(flt)
    logger.addFilter(flt)
    logger.warning("conexión a %s con password=%s", "jdbc:oracle:thin:@10.0.0.5:1521/X", "otraClave99")
    try:
        raise ValueError("falló con valorUltraSecreto")
    except ValueError:
        logger.exception("error")
    text = caplog.text
    for leak in ("10.0.0.5", "otraClave99", "valorUltraSecreto"):
        assert leak not in text
    assert "falló con <redactado len=17>" in text
