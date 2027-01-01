#ifndef PARRU_W64_LANGINFO_H
#define PARRU_W64_LANGINFO_H

typedef int nl_item;

#define CODESET 14
#define D_T_FMT 15
#define D_FMT 16
#define T_FMT 17
#define T_FMT_AMPM 18
#define AM_STR 19
#define PM_STR 20
#define DAY_1 21
#define DAY_2 22
#define DAY_3 23
#define DAY_4 24
#define DAY_5 25
#define DAY_6 26
#define DAY_7 27
#define ABDAY_1 28
#define ABDAY_2 29
#define ABDAY_3 30
#define ABDAY_4 31
#define ABDAY_5 32
#define ABDAY_6 33
#define ABDAY_7 34
#define MON_1 35
#define MON_2 36
#define MON_3 37
#define MON_4 38
#define MON_5 39
#define MON_6 40
#define MON_7 41
#define MON_8 42
#define MON_9 43
#define MON_10 44
#define MON_11 45
#define MON_12 46
#define ABMON_1 47
#define ABMON_2 48
#define ABMON_3 49
#define ABMON_4 50
#define ABMON_5 51
#define ABMON_6 52
#define ABMON_7 53
#define ABMON_8 54
#define ABMON_9 55
#define ABMON_10 56
#define ABMON_11 57
#define ABMON_12 58
#define RADIXCHAR 59
#define THOUSEP 60
#define CRNCYSTR 61
#define YESEXPR 62
#define NOEXPR 63

static inline char *nl_langinfo(nl_item item) {
    static const char *const days[] = {
        "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"
    };
    static const char *const abdays[] = {
        "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
    };
    static const char *const mons[] = {
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December"
    };
    static const char *const abmons[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    if (item >= DAY_1 && item <= DAY_7) return (char *)days[item - DAY_1];
    if (item >= ABDAY_1 && item <= ABDAY_7) return (char *)abdays[item - ABDAY_1];
    if (item >= MON_1 && item <= MON_12) return (char *)mons[item - MON_1];
    if (item >= ABMON_1 && item <= ABMON_12) return (char *)abmons[item - ABMON_1];
    switch (item) {
        case CODESET: return (char *)"UTF-8";
        case D_T_FMT: return (char *)"%a %b %e %H:%M:%S %Y";
        case D_FMT: return (char *)"%m/%d/%y";
        case T_FMT: return (char *)"%H:%M:%S";
        case T_FMT_AMPM: return (char *)"%I:%M:%S %p";
        case AM_STR: return (char *)"AM";
        case PM_STR: return (char *)"PM";
        case RADIXCHAR: return (char *)".";
        case THOUSEP: return (char *)"";
        case CRNCYSTR: return (char *)"";
        case YESEXPR: return (char *)"^[yY]";
        case NOEXPR: return (char *)"^[nN]";
        default: return (char *)"";
    }
}

#endif
