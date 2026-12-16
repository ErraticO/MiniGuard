"""Localized Click presentation without modifying Click's global gettext state."""
from __future__ import annotations

import copy
import sys

import click

from . import get_locale, set_locale, translate


class LocalizedFormatter(click.HelpFormatter):
    def write_usage(self, prog, args="", prefix=None):
        super().write_usage(prog, args, prefix=translate("cli.usage") + " ")

    def write_dl(self, rows, col_max=30, col_spacing=2):
        rows = [(term, description.replace("[default:", "[" + translate("cli.default") + ":")
                 .replace("; required]", "; " + translate("cli.required") + "]")
                 .replace("[required]", "[" + translate("cli.required") + "]"))
                for term, description in rows]
        super().write_dl(rows, col_max=col_max, col_spacing=col_spacing)

    def write_heading(self, heading):
        heading = {"Options": translate("cli.options"), "Commands": translate("cli.commands")}.get(heading, heading)
        super().write_heading(heading)


class LocalizedContext(click.Context):
    formatter_class = LocalizedFormatter


class LocalizedCommand(click.Command):
    context_class = LocalizedContext

    def get_short_help_str(self, limit=45):
        return translate(self.help) if self.help and self.help.startswith("cli.") else super().get_short_help_str(limit)

    def format_help(self, ctx, formatter):
        localized = copy.copy(self)
        localized.help = translate(self.help) if self.help and self.help.startswith("cli.") else self.help
        localized.params = [copy.copy(param) for param in self.get_params(ctx)]
        for param in localized.params:
            if isinstance(param, click.Option):
                if "--help" in param.opts:
                    param.help = translate("cli.help")
                elif param.help and param.help.startswith("cli."):
                    param.help = translate(param.help)
        # The automatic help option is already included in this copied list.
        localized.add_help_option = False
        click.Command.format_help(localized, ctx, formatter)


def _error_message(exc):
    if isinstance(exc, click.MissingParameter):
        hint = exc.param_hint or (exc.param.get_error_hint(exc.ctx) if exc.param else "")
        return translate("cli.missing_parameter", parameter=hint)
    if isinstance(exc, click.NoSuchOption):
        return translate("cli.no_option", option=exc.option_name)
    if isinstance(exc, click.BadParameter):
        parameter = exc.param_hint or (exc.param.get_error_hint(exc.ctx) if exc.param else "")
        if exc.param is not None and isinstance(exc.param.type, click.Choice):
            detail = translate("cli.invalid_choice", choices=", ".join(exc.param.type.choices))
        elif exc.param is not None and isinstance(exc.param.type, click.IntRange):
            detail = translate("cli.range", minimum=exc.param.type.min, maximum=exc.param.type.max)
        elif exc.param is not None and isinstance(exc.param.type, click.types.IntParamType):
            detail = translate("cli.integer")
        elif exc.param is not None and isinstance(exc.param.type, click.Path):
            detail = translate("cli.path")
        else:
            detail = translate("cli.invalid_parameter")
        return translate("cli.invalid_value", parameter=parameter, message=detail)
    message = exc.format_message()
    if message.startswith("No such command '"):
        return translate("cli.no_command", command=message.split("'", 2)[1])
    if message.startswith("Got unexpected extra argument"):
        return translate("cli.unexpected_arguments")
    return message


class LocalizedGroup(LocalizedCommand, click.Group):
    command_class = LocalizedCommand
    group_class = type

    def parse_args(self, ctx, args):
        # Resolve before Click's eager --help callback, but never scan a launched
        # command's arguments (e.g. `run -- agent --lang ja`).
        if ctx.parent is None:
            preference = None
            for index, arg in enumerate(args):
                if arg == "--lang" and index + 1 < len(args):
                    preference = args[index + 1]
                    break
                if arg.startswith("--lang="):
                    preference = arg.partition("=")[2]
                    break
                if not arg.startswith("-") or arg == "--":
                    break
            set_locale(preference)
        ctx.formatter_class = LocalizedFormatter
        return super().parse_args(ctx, args)

    def main(self, *args, standalone_mode=True, **kwargs):
        if not standalone_mode:
            return super().main(*args, standalone_mode=False, **kwargs)
        previous = get_locale()
        try:
            result = super().main(*args, standalone_mode=False, **kwargs)
            return result
        except click.ClickException as exc:
            if isinstance(exc, click.UsageError) and exc.ctx is not None:
                click.echo(exc.ctx.get_usage(), err=True)
                click.echo(translate("cli.help_hint", command=exc.ctx.command_path), err=True)
            click.echo(translate("cli.error", message=_error_message(exc)), err=True)
            sys.exit(exc.exit_code)
        except click.Abort:
            click.echo(translate("cli.aborted"), err=True)
            sys.exit(1)
        finally:
            set_locale(previous)
