"""Cloud Semantic Validator 실행기

이 파일을 실행하면 web/ 폴더를 내 컴퓨터(127.0.0.1)에서 웹 페이지로 열고, 브라우저를 자동으로 띄운다.
설치할 패키지는 없다. Python 3.7 이상만 있으면 된다.

    python start.py        (Windows: 실행하기_Windows.bat 더블클릭)

이 창을 닫거나 Ctrl+C를 누르면 프로그램이 꺼진다.
"""
import functools
import http.server
import os
import threading
import webbrowser

ROOT = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(ROOT, "web")


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map,
                      ".js": "text/javascript", ".ttl": "text/turtle; charset=utf-8",
                      ".rq": "application/sparql-query; charset=utf-8", ".json": "application/json"}

    def log_message(self, *args):  # 접속 기록은 화면에 찍지 않는다
        pass


def main() -> None:
    if not os.path.isfile(os.path.join(WEB, "index.html")):
        print("web 폴더를 찾을 수 없습니다. 압축을 모두 푼 뒤 1_프로그램 폴더 안에서 실행해 주세요.")
        input("Enter를 누르면 닫힙니다.")
        return
    handler = functools.partial(QuietHandler, directory=WEB)
    server = None
    for port in range(8000, 8020):  # 8000번이 쓰이고 있으면 다음 번호를 쓴다
        try:
            server = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
            break
        except OSError:
            continue
    if server is None:
        print("빈 포트(8000~8019)를 찾지 못했습니다. 다른 프로그램을 닫고 다시 실행해 주세요.")
        input("Enter를 누르면 닫힙니다.")
        return
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print("=" * 60)
    print(" Cloud Semantic Validator 가 실행되었습니다.")
    print(f" 브라우저 주소: {url}")
    print(" 브라우저가 자동으로 열리지 않으면 위 주소를 직접 입력하세요.")
    print(" 끝내려면 이 창을 닫거나 Ctrl+C 를 누르세요.")
    print("=" * 60)
    threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
