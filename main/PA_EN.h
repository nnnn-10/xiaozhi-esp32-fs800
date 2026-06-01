#ifndef __PA_EN_H
#define __PA_EN_H

#ifdef __cplusplus
extern "C"
{
#endif

    void init_PA_gpio(void);
    void PA_gpio_pull(bool num);

#ifdef __cplusplus
}
#endif
#endif