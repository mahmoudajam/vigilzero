"""Run blocking work off the GUI thread and deliver results back on it."""
import threading
import weakref
from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import QObject, Qt, Signal, Slot

from ..scope import Cancelled


class Jobs(QObject):
    _finished = Signal(object, object)

    def __init__(self, parent=None, workers=6):
        super().__init__(parent)
        self._pool = ThreadPoolExecutor(workers, thread_name_prefix="vigilzero-gui")
        self._lock = threading.Lock()
        self._active = 0
        self._closing = False
        self._cancels = weakref.WeakSet()
        self.cancel = self.new_cancel()
        self._finished.connect(self._deliver, Qt.ConnectionType.QueuedConnection)

    @property
    def active(self):
        with self._lock:
            return self._active

    def new_cancel(self):
        """A cancel token that is also set when the window closes."""
        event = threading.Event()
        self._cancels.add(event)
        return event

    def run(self, fn, done=None, failed=None, stopped=None):
        """Call fn() in a worker, then done(result), failed(message) or stopped(None) on the GUI thread."""
        if self._closing:
            return
        with self._lock:
            self._active += 1

        def work():
            try:
                callback, value = done, fn()
            except Cancelled:
                callback, value = stopped, None
            except Exception as e:
                callback, value = failed, str(e) or type(e).__name__
            finally:
                with self._lock:
                    self._active -= 1
            if callback and not self._closing:
                self._finished.emit(callback, value)

        self._pool.submit(work)

    @Slot(object, object)
    def _deliver(self, callback, value):
        if not self._closing:
            callback(value)

    def shutdown(self):
        self._closing = True
        for event in list(self._cancels):
            event.set()
        self._pool.shutdown(wait=True, cancel_futures=True)
