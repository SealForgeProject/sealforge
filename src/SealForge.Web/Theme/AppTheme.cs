using MudBlazor;

namespace SealForge.Web.Theme;

public static class AppTheme
{
    public static MudTheme Instance { get; } = new()
    {
        PaletteLight = new PaletteLight
        {
            Primary = "#316b73",
            PrimaryContrastText = "#ffffff",
            Secondary = "#56666a",
            SecondaryContrastText = "#ffffff",
            Tertiary = "#56666a",
            TertiaryContrastText = "#ffffff",
            Info = "#2b638a",
            InfoContrastText = "#ffffff",
            Success = "#236a45",
            SuccessContrastText = "#ffffff",
            Warning = "#865111",
            WarningContrastText = "#ffffff",
            Error = "#a42c37",
            ErrorContrastText = "#ffffff",
            AppbarBackground = "#ffffff",
            AppbarText = "#203033",
            DrawerBackground = "#f7f8f5",
            DrawerText = "#203033",
            Background = "#f7f8f5",
            BackgroundGray = "#f7f8f5",
            Surface = "#ffffff",
            DrawerIcon = "#316b73",
            TextPrimary = "#203033",
            TextSecondary = "#56666a",
            Dark = "#151b1d",
            DarkLighten = "#1c2426",
            LinesDefault = "#d8e1de",
            LinesInputs = "#7a8a8c",
            Divider = "#d8e1de",
            TableLines = "#d8e1de",
        },
        PaletteDark = new PaletteDark
        {
            Primary = "#87c2c6",
            PrimaryContrastText = "#151b1d",
            Secondary = "#a7bcbb",
            SecondaryContrastText = "#151b1d",
            Tertiary = "#a7bcbb",
            TertiaryContrastText = "#151b1d",
            Info = "#9dc6e3",
            InfoContrastText = "#151b1d",
            Success = "#91d2aa",
            SuccessContrastText = "#151b1d",
            Warning = "#e2bc74",
            WarningContrastText = "#151b1d",
            Error = "#f29ca5",
            ErrorContrastText = "#151b1d",
            Background = "#151b1d",
            BackgroundGray = "#151b1d",
            Surface = "#1c2426",
            DrawerBackground = "#1c2426",
            DrawerText = "#eef5f3",
            AppbarBackground = "#1c2426",
            AppbarText = "#eef5f3",
            DrawerIcon = "#87c2c6",
            TextPrimary = "#eef5f3",
            TextSecondary = "#a7bcbb",
            Dark = "#151b1d",
            DarkLighten = "#1c2426",
            LinesDefault = "#33454a",
            LinesInputs = "#7e8f94",
            Divider = "#33454a",
            TableLines = "#33454a",
        },
        Typography = new Typography
        {
            Default = new DefaultTypography
            {
                FontFamily = new[] { "Inter", "Segoe UI", "Roboto", "sans-serif" },
                FontSize = ".875rem",
                FontWeight = "400",
                LineHeight = "1.5",
            },
            H4 = new H4Typography
            {
                FontSize = "1.5rem",
                FontWeight = "600",
                LineHeight = "1.3",
            },
            H5 = new H5Typography
            {
                FontSize = "1.25rem",
                FontWeight = "600",
                LineHeight = "1.35",
            },
            H6 = new H6Typography
            {
                FontSize = "1.0625rem",
                FontWeight = "600",
                LineHeight = "1.4",
            },
            Subtitle1 = new Subtitle1Typography
            {
                FontSize = ".9375rem",
                FontWeight = "500",
            },
            Subtitle2 = new Subtitle2Typography
            {
                FontSize = ".8125rem",
                FontWeight = "500",
                LineHeight = "1.375",
            },
            Body1 = new Body1Typography
            {
                FontSize = ".875rem",
                FontWeight = "400",
                LineHeight = "1.625",
            },
            Body2 = new Body2Typography
            {
                FontSize = ".8125rem",
                FontWeight = "400",
                LineHeight = "1.5",
            },
            Button = new ButtonTypography
            {
                FontSize = ".875rem",
                FontWeight = "500",
                LineHeight = "1.75",
                TextTransform = "none",
            },
            Caption = new CaptionTypography
            {
                FontSize = ".75rem",
                FontWeight = "400",
            },
            Overline = new OverlineTypography
            {
                FontSize = ".6875rem",
                FontWeight = "600",
                LineHeight = "1.25",
                LetterSpacing = ".08em",
                TextTransform = "uppercase",
            },
        },
        LayoutProperties = new LayoutProperties
        {
            DefaultBorderRadius = "8px",
            AppbarHeight = "64px",
            DrawerWidthLeft = "260px",
        },
    };
}
