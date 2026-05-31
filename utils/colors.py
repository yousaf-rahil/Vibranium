from colorama import init, Fore, Style

init(autoreset=True)


class Colors:

    @staticmethod
    def safe(text):
        return f"{Style.BRIGHT}{Fore.GREEN}{text}{Style.RESET_ALL}"

    @staticmethod
    def warning(text):
        return f"{Style.BRIGHT}{Fore.YELLOW}{text}{Style.RESET_ALL}"

    @staticmethod
    def danger(text):
        return f"{Style.BRIGHT}{Fore.RED}{text}{Style.RESET_ALL}"

    @staticmethod
    def info(text):
        return f"{Style.BRIGHT}{Fore.CYAN}{text}{Style.RESET_ALL}"

    @staticmethod
    def header(text):
        return f"{Style.BRIGHT}{Fore.WHITE}{text}{Style.RESET_ALL}"

    @staticmethod
    def label(text):
        return f"{Style.BRIGHT}{Fore.BLUE}{text}{Style.RESET_ALL}"


def print_banner():
    banner = f"""
{Style.BRIGHT}{Fore.CYAN}
  ██╗   ██╗██╗██████╗ ██████╗  █████╗ ███╗   ██╗██╗██╗   ██╗███╗   ███╗
  ██║   ██║██║██╔══██╗██╔══██╗██╔══██╗████╗  ██║██║██║   ██║████╗ ████║
  ██║   ██║██║██████╔╝██████╔╝███████║██╔██╗ ██║██║██║   ██║██╔████╔██║
  ╚██╗ ██╔╝██║██╔══██╗██╔══██╗██╔══██║██║╚██╗██║██║██║   ██║██║╚██╔╝██║
   ╚████╔╝ ██║██████╔╝██║  ██║██║  ██║██║ ╚████║██║╚██████╔╝██║ ╚═╝ ██║
    ╚═══╝  ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝ ╚═════╝ ╚═╝     ╚═╝
{Style.RESET_ALL}{Style.BRIGHT}{Fore.WHITE}
            [ URL Threat Intelligence Scanner v1.0 ]
              By Yousaf Rahil  |  Educational Use Only
{Style.RESET_ALL}"""
    print(banner)


def print_separator():
    print(f"{Style.BRIGHT}{Fore.WHITE}{'=' * 50}{Style.RESET_ALL}")